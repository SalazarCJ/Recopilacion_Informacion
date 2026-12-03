//! Análisis de protocolos (fase 5).
//!
//! Responsabilidad: inspeccionar en profundidad los servicios identificados, con un número
//! acotado de peticiones por servicio y sin modificar nada en el servidor.
//!
//! | Análisis | Cuándo | Conexiones |
//! |----------|--------|------------|
//! | [`http`]: estado, cabeceras y título de `GET /` | servicio `http`/`https` | 1 |
//! | [`tls`]: versiones 1.0–1.3, suite, certificado | servicio TLS o puerto TLS habitual | 4 |
//! | [`dns`]: `version.bind` y recursión | servicio `domain` o puerto 53 | 2 |
//!
//! Módulos de apoyo: [`io`] (E/S acotada y saneado) y [`tls_client`] (rustls de inspección).

pub mod dns;
pub mod http;
pub mod io;
pub mod tls;
pub mod tls_client;

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::core::config::ScanConfig;
use crate::core::engine::Stage;
use crate::core::model::{DnsInfo, Host, HttpInfo, PortResult, TlsInfo};
use crate::core::progress::Progress;
use crate::core::throttle::RateLimiter;
use crate::fingerprint::ports::{is_https_port, is_tls_port};

/// Espera máxima de una respuesta.
const MAX_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Job {
    Http { tls: bool },
    Tls,
    Dns,
}

enum JobResult {
    Http(HttpInfo),
    Tls(TlsInfo),
    Dns(DnsInfo),
}

/// Análisis que corresponden a un puerto abierto según su servicio.
fn jobs_for(port: &PortResult) -> Vec<Job> {
    let name = port.service.as_ref().map_or("", |s| s.name.as_str());
    let tls = port.service.as_ref().is_some_and(|s| s.tls) || is_tls_port(port.port);
    let mut jobs = Vec::new();
    if tls {
        jobs.push(Job::Tls);
    }
    if matches!(
        name,
        "http" | "https" | "elasticsearch" | "docker" | "kubernetes-api" | "kubelet"
    ) || (tls && is_https_port(port.port))
    {
        jobs.push(Job::Http { tls });
    }
    if name == "domain" || port.port == 53 {
        jobs.push(Job::Dns);
    }
    jobs
}

/// Analiza los protocolos de todos los puertos abiertos de `hosts`, in situ.
pub async fn analyze(
    hosts: &mut [Host],
    config: &ScanConfig,
    cancel: &CancellationToken,
    progress: &Progress,
) {
    let work: Vec<(usize, usize, SocketAddrV4, Job)> = hosts
        .iter()
        .enumerate()
        .flat_map(|(h, host)| {
            host.ports.iter().enumerate().flat_map(move |(p, port)| {
                jobs_for(port)
                    .into_iter()
                    .map(move |job| (h, p, SocketAddrV4::new(host.ip, port.port), job))
            })
        })
        .collect();
    progress.start(Stage::ProtocolAnalysis, work.len() as u64);

    let limiter = Arc::new(RateLimiter::new(config.rate_per_sec()));
    let slots = Arc::new(Semaphore::new(config.concurrency()));
    let wait = config.timeout().max(Duration::from_secs(2)).min(MAX_WAIT);
    let mut tasks = JoinSet::new();
    let mut results = Vec::new();

    for (h, p, addr, job) in work {
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            permit = Arc::clone(&slots).acquire_owned() => permit,
        };
        let Ok(permit) = permit else { break };
        let (limiter, cancel) = (Arc::clone(&limiter), cancel.clone());
        tasks.spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                result = run_job(addr, job, wait, &limiter) => Some((h, p, result)),
            }
        });
        while let Some(done) = tasks.try_join_next() {
            push_result(&mut results, done.ok().flatten(), progress);
        }
    }
    while let Some(done) = tasks.join_next().await {
        push_result(&mut results, done.ok().flatten(), progress);
    }

    for (h, p, result) in results {
        let Some(port) = hosts.get_mut(h).and_then(|host| host.ports.get_mut(p)) else {
            continue;
        };
        match result {
            JobResult::Http(info) => port.http = Some(info),
            JobResult::Tls(info) => port.tls = Some(info),
            JobResult::Dns(info) => port.dns = Some(info),
        }
    }
}

type Analyzed = (usize, usize, Option<JobResult>);

fn push_result(
    results: &mut Vec<(usize, usize, JobResult)>,
    done: Option<Analyzed>,
    progress: &Progress,
) {
    if let Some((h, p, result)) = done {
        progress.advance(1);
        if let Some(result) = result {
            progress.found();
            results.push((h, p, result));
        }
    }
}

async fn run_job(
    addr: SocketAddrV4,
    job: Job,
    wait: Duration,
    limiter: &RateLimiter,
) -> Option<JobResult> {
    match job {
        Job::Tls => tls::analyze(addr, wait, limiter).await.map(JobResult::Tls),
        Job::Dns => dns::analyze(addr, wait, limiter).await.map(JobResult::Dns),
        Job::Http { tls } => {
            limiter.acquire().await;
            let host = addr.ip().to_string();
            let response = if tls {
                let config = tls_client::default_config().ok()?;
                let mut session = tls_client::connect_tls(addr, config, wait).await.ok()?;
                http::fetch(&mut session.stream, &host, "/", wait).await
            } else {
                let mut stream = io::connect(addr, wait).await.ok()?;
                http::fetch(&mut stream, &host, "/", wait).await
            };
            response.map(|resp| JobResult::Http(resp.into_info(tls)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{Confidence, HostStatus, Service};

    fn port(number: u16, name: &str, tls: bool) -> PortResult {
        let mut port = PortResult::open(number, None);
        port.service = Some(Service {
            name: name.into(),
            product: None,
            version: None,
            banner: None,
            tls,
            confidence: Confidence::saturating(90),
        });
        port
    }

    #[test]
    fn seleccion_de_analisis() {
        assert_eq!(
            jobs_for(&port(80, "http", false)),
            vec![Job::Http { tls: false }]
        );
        assert_eq!(
            jobs_for(&port(443, "https", true)),
            vec![Job::Tls, Job::Http { tls: true }]
        );
        assert_eq!(jobs_for(&port(993, "imap", true)), vec![Job::Tls]);
        assert_eq!(jobs_for(&port(53, "domain", false)), vec![Job::Dns]);
        assert!(jobs_for(&port(22, "ssh", false)).is_empty());
        // Puerto TLS habitual aunque la identificación fallara.
        assert_eq!(
            jobs_for(&PortResult::open(8443, None)),
            vec![Job::Tls, Job::Http { tls: true }]
        );
    }

    #[tokio::test]
    async fn http_en_claro_sobre_servidor_local() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let number = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nServer: prueba\r\nX-Powered-By: PHP/7.4.3\r\n\r\n<title>Hola</title>")
                    .await;
            }
        });
        let mut host = Host::new(std::net::Ipv4Addr::LOCALHOST, HostStatus::Up);
        host.ports.push(port(number, "http", false));
        let mut hosts = vec![host];
        let config = ScanConfig::new(8, 1_000, 1_000, 8).unwrap();
        analyze(
            &mut hosts,
            &config,
            &CancellationToken::new(),
            &Progress::new(),
        )
        .await;
        let http = hosts[0].ports[0].http.as_ref().unwrap();
        assert_eq!(http.status, 200);
        assert_eq!(http.header("x-powered-by"), Some("PHP/7.4.3"));
        assert_eq!(http.title.as_deref(), Some("Hola"));
    }
}
