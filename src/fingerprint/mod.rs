//! Identificación de servicios (fase 4).
//!
//! Para cada puerto abierto, como mucho dos conexiones:
//!
//! 1. Si el puerto usa TLS habitualmente, handshake de inspección y, si procede, `GET /`
//!    cifrado (o lectura del saludo en IMAPS/POP3S/SMTPS).
//! 2. En claro: lectura pasiva del banner; si el servidor no habla primero, **una** sonda
//!    mínima según [`ports::probe_for`] (que no envía nada a impresoras ni protocolos
//!    industriales o binarios). Si la respuesta delata TLS, se reintenta con TLS.
//! 3. Si nada encaja, se usa el servicio habitual del puerto con confianza baja.
//!
//! Los banners se sanean y truncan ([`signatures::BANNER_MAX`]).

pub mod ports;
pub mod signatures;

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::core::config::ScanConfig;
use crate::core::engine::Stage;
use crate::core::model::{Host, Service};
use crate::core::progress::Progress;
use crate::core::throttle::RateLimiter;
use crate::protocols::io::{connect, read_limited, write_all};
use crate::protocols::{http, tls, tls_client};
use ports::ProbeKind;

/// Espera máxima por un banner o una respuesta.
const MAX_READ_WAIT: Duration = Duration::from_secs(3);
/// Silencio que da por terminada una respuesta ya iniciada.
const IDLE: Duration = Duration::from_millis(300);
/// Bytes leídos como mucho por respuesta.
const READ_LIMIT: usize = 8 * 1024;

struct Detector {
    timeout: Duration,
    read_wait: Duration,
    limiter: RateLimiter,
    tls: Option<Arc<ClientConfig>>,
}

/// Identifica los servicios de todos los puertos abiertos de `hosts`, in situ.
pub async fn identify_services(
    hosts: &mut [Host],
    config: &ScanConfig,
    cancel: &CancellationToken,
    progress: &Progress,
) {
    let targets: Vec<(usize, usize, SocketAddrV4)> = hosts
        .iter()
        .enumerate()
        .flat_map(|(h, host)| {
            host.ports
                .iter()
                .enumerate()
                .map(move |(p, port)| (h, p, SocketAddrV4::new(host.ip, port.port)))
        })
        .collect();
    progress.start(Stage::ServiceDetection, targets.len() as u64);

    let detector = Arc::new(Detector {
        timeout: config.timeout(),
        read_wait: config.timeout().min(MAX_READ_WAIT),
        limiter: RateLimiter::new(config.rate_per_sec()),
        tls: tls_client::default_config().ok(),
    });
    let slots = Arc::new(Semaphore::new(config.concurrency()));
    let mut tasks = JoinSet::new();
    let mut results = Vec::with_capacity(targets.len());

    for (h, p, addr) in targets {
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            permit = Arc::clone(&slots).acquire_owned() => permit,
        };
        let Ok(permit) = permit else { break };
        let (detector, cancel) = (Arc::clone(&detector), cancel.clone());
        tasks.spawn(async move {
            let _permit = permit;
            let service = tokio::select! {
                biased;
                () = cancel.cancelled() => return None,
                service = detector.detect(addr) => service,
            };
            Some((h, p, service))
        });
        while let Some(done) = tasks.try_join_next() {
            collect(&mut results, done.ok().flatten(), progress);
        }
    }
    while let Some(done) = tasks.join_next().await {
        collect(&mut results, done.ok().flatten(), progress);
    }
    for (h, p, service) in results {
        if let Some(port) = hosts.get_mut(h).and_then(|host| host.ports.get_mut(p)) {
            port.service = service;
        }
    }
}

type Detected = (usize, usize, Option<Service>);

fn collect(results: &mut Vec<Detected>, done: Option<Detected>, progress: &Progress) {
    if let Some(result) = done {
        progress.advance(1);
        if result
            .2
            .as_ref()
            .is_some_and(|s| s.confidence.value() > signatures::PORT_ONLY)
        {
            progress.found();
        }
        results.push(result);
    }
}

impl Detector {
    async fn detect(&self, addr: SocketAddrV4) -> Option<Service> {
        let port = addr.port();
        let mut tried_tls = false;
        if ports::is_tls_port(port) {
            tried_tls = true;
            if let Some(service) = self.detect_tls(addr).await {
                return Some(service);
            }
        }
        let (service, raw, smells_tls) = self.detect_plain(addr).await;
        if let Some(service) = service {
            return Some(service);
        }
        if smells_tls && !tried_tls {
            tried_tls = true;
            if let Some(service) = self.detect_tls(addr).await {
                return Some(service);
            }
        }
        // Último recurso: ¿habla TLS aunque rustls no pueda negociar (solo TLS 1.0/1.1 o
        // suites antiguas)? Nunca a puertos sin sonda permitida (impresoras, industrial…).
        let may_be_tls = tried_tls || smells_tls || raw.is_empty();
        if may_be_tls && ports::probe_for(port) != ProbeKind::None {
            self.limiter.acquire().await;
            if tls::speaks_tls(addr, self.timeout).await {
                return Some(legacy_tls_service(port));
            }
        }
        signatures::from_port(port, &raw, false)
            .or_else(|| (!raw.is_empty()).then(|| unknown(&raw)))
    }

    /// Banner pasivo y, si no llega, una única sonda. Devuelve también los bytes recibidos
    /// y si la respuesta sugiere que el puerto habla TLS.
    async fn detect_plain(&self, addr: SocketAddrV4) -> (Option<Service>, Vec<u8>, bool) {
        let port = addr.port();
        self.limiter.acquire().await;
        let Ok(mut stream) = connect(addr, self.timeout).await else {
            return (None, Vec::new(), false);
        };
        let banner = read_limited(&mut stream, READ_LIMIT, self.read_wait, IDLE).await;
        if !banner.is_empty() {
            debug!(%addr, bytes = banner.len(), "banner recibido");
            return (signatures::from_banner(port, &banner), banner, false);
        }
        let kind = ports::probe_for(port);
        let request: Vec<u8> = match kind {
            ProbeKind::None => return (None, banner, false),
            ProbeKind::Http(path) => http::build_request(&addr.ip().to_string(), path),
            ProbeKind::Redis => b"PING\r\n".to_vec(),
            ProbeKind::Postgres => vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f],
            ProbeKind::Memcached => b"version\r\n".to_vec(),
        };
        if write_all(&mut stream, &request, self.timeout)
            .await
            .is_err()
        {
            return (None, banner, false);
        }
        let reply = read_limited(&mut stream, READ_LIMIT, self.read_wait, IDLE).await;
        let smells_tls = looks_like_tls(&reply);
        (signatures::from_reply(kind, &reply), reply, smells_tls)
    }

    async fn detect_tls(&self, addr: SocketAddrV4) -> Option<Service> {
        let config = Arc::clone(self.tls.as_ref()?);
        let port = addr.port();
        self.limiter.acquire().await;
        let mut session = tls_client::connect_tls(addr, config, self.timeout)
            .await
            .ok()?;
        debug!(%addr, version = ?session.version, "handshake TLS completado");

        let service = if ports::is_https_port(port) || ports::service_for_port(port).is_none() {
            http::fetch(
                &mut session.stream,
                &addr.ip().to_string(),
                "/",
                self.read_wait,
            )
            .await
            .map(|resp| signatures::from_http(&resp, true))
        } else {
            let banner = read_limited(&mut session.stream, READ_LIMIT, self.read_wait, IDLE).await;
            signatures::from_banner(port, &banner)
        };
        let mut service = service
            .or_else(|| signatures::from_port(port, &[], true))
            .unwrap_or_else(|| unknown(&[]));
        service.tls = true;
        if service.name == "http" {
            "https".clone_into(&mut service.name);
        }
        Some(service)
    }
}

/// Servicio TLS que rustls no pudo negociar (versiones o suites heredadas).
fn legacy_tls_service(port: u16) -> Service {
    let mut svc = signatures::from_port(port, &[], true).unwrap_or_else(|| unknown(&[]));
    svc.name = match svc.name.as_str() {
        "http" | "desconocido" if ports::is_https_port(port) || svc.name == "http" => {
            "https".into()
        }
        "desconocido" => "ssl".into(),
        other => other.to_owned(),
    };
    svc.tls = true;
    svc.confidence = crate::core::model::Confidence::saturating(60);
    svc.banner =
        Some("TLS: solo versiones o suites heredadas (no negociable con TLS 1.2+ moderno)".into());
    svc
}

/// Servicio no identificado del que se conserva la respuesta.
fn unknown(raw: &[u8]) -> Service {
    Service {
        name: "desconocido".into(),
        product: None,
        version: None,
        banner: (!raw.is_empty())
            .then(|| crate::protocols::io::sanitize(raw, signatures::BANNER_MAX)),
        tls: false,
        confidence: crate::core::model::Confidence::saturating(10),
    }
}

/// Respuesta típica de un servidor TLS a texto en claro (alerta TLS o aviso de nginx).
fn looks_like_tls(reply: &[u8]) -> bool {
    matches!(reply, [0x15, 0x03, ..]) || {
        let text = String::from_utf8_lossy(reply);
        text.contains("plain HTTP request was sent to HTTPS port")
            || text.contains("speaking plain HTTP to an SSL-enabled server")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{HostStatus, PortResult};
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve(
        reply_first: Option<&'static [u8]>,
        reply_to_request: Option<&'static [u8]>,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Some(banner) = reply_first {
                        let _ = sock.write_all(banner).await;
                    }
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = sock.read(&mut buf).await {
                        if n > 0 {
                            if let Some(reply) = reply_to_request {
                                let _ = sock.write_all(reply).await;
                            }
                        }
                    }
                });
            }
        });
        port
    }

    fn host_with(port: u16) -> Vec<Host> {
        let mut host = Host::new(Ipv4Addr::LOCALHOST, HostStatus::Up);
        host.ports.push(PortResult::open(port, None));
        vec![host]
    }

    fn config() -> ScanConfig {
        ScanConfig::new(16, 1_000, 1_000, 16).unwrap()
    }

    async fn identify(port: u16) -> Option<Service> {
        let mut hosts = host_with(port);
        identify_services(
            &mut hosts,
            &config(),
            &CancellationToken::new(),
            &Progress::new(),
        )
        .await;
        hosts[0].ports[0].service.clone()
    }

    #[tokio::test]
    async fn banner_ssh() {
        let port = serve(Some(b"SSH-2.0-OpenSSH_9.6p1 Debian\r\n"), None).await;
        let svc = identify(port).await.unwrap();
        assert_eq!(svc.display_name(), "OpenSSH 9.6p1");
    }

    #[tokio::test]
    async fn servidor_http_silencioso() {
        let port = serve(
            None,
            Some(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n"),
        )
        .await;
        let svc = identify(port).await.unwrap();
        assert_eq!(
            (svc.name.as_str(), svc.display_name().as_str()),
            ("http", "nginx 1.24.0")
        );
        assert!(!svc.tls);
    }

    #[tokio::test]
    async fn puerto_mudo_desconocido() {
        let port = serve(None, None).await;
        let svc = identify(port).await;
        assert!(svc.is_none(), "{svc:?}");
    }

    #[test]
    fn detecta_respuestas_tls() {
        assert!(looks_like_tls(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x50]));
        assert!(looks_like_tls(
            b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"
        ));
        assert!(!looks_like_tls(b"HTTP/1.1 200 OK\r\n\r\n"));
    }
}
