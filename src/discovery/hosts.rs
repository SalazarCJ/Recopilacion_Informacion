//! Sondeo de hosts y enriquecimiento con datos locales (MAC, fabricante, gateway).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::arp::ArpEntry;
use super::oui::OuiDb;
use crate::core::config::ScanConfig;
use crate::core::engine::Stage;
use crate::core::model::{Host, HostStatus, NetworkContext, UpReason};
use crate::core::progress::Progress;
use crate::core::throttle::RateLimiter;
use crate::scanner::probe::{ProbeOutcome, tcp_probe};

/// Puertos que se prueban para decidir si un host está activo, por orden de probabilidad.
///
/// Cubre servidores web, Linux (SSH), Windows (SMB, RDP, NetBIOS), DNS y paneles web.
/// Basta un puerto abierto **o cerrado** (RST) para considerar el host activo.
pub const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 3389, 8080, 53, 139];

/// Resultado del sondeo.
#[derive(Debug, Clone)]
pub struct ProbeSummary {
    /// Hosts sondeados con su estado, ordenados por IP.
    pub hosts: Vec<Host>,
    /// Sondas que fallaron por errores locales (no por la red).
    pub probe_errors: usize,
}

/// Recursos compartidos por todas las sondas de una operación.
struct Prober {
    ports: &'static [u16],
    timeout: Duration,
    connections: Semaphore,
    limiter: RateLimiter,
    cancel: CancellationToken,
}

struct Verdict {
    host: Host,
    errors: usize,
}

/// Sondea los hosts respetando concurrencia, velocidad, timeout y cancelación.
///
/// Las direcciones de las interfaces locales se marcan activas sin generar tráfico. Si se
/// cancela, devuelve solo los hosts que llegaron a una conclusión.
pub async fn probe_hosts(
    hosts: &[Ipv4Addr],
    context: &NetworkContext,
    config: &ScanConfig,
    cancel: &CancellationToken,
    progress: &Progress,
) -> ProbeSummary {
    let prober = Arc::new(Prober {
        ports: DISCOVERY_PORTS,
        timeout: config.timeout(),
        connections: Semaphore::new(config.concurrency()),
        limiter: RateLimiter::new(config.rate_per_sec()),
        cancel: cancel.clone(),
    });
    // Limita las tareas vivas para que la memoria no crezca con el tamaño del objetivo.
    let host_slots = Arc::new(Semaphore::new(config.concurrency()));
    let mut tasks = JoinSet::new();
    let mut verdicts = Vec::with_capacity(hosts.len());
    progress.start(Stage::Discovery, hosts.len() as u64);
    let collect = |verdicts: &mut Vec<Verdict>, verdict: Option<Verdict>| {
        if let Some(verdict) = verdict {
            progress.advance(1);
            if verdict.host.status == HostStatus::Up {
                progress.found();
            }
            verdicts.push(verdict);
        }
    };

    for &ip in hosts {
        if cancel.is_cancelled() {
            break;
        }
        if context.interface_with_ip(ip).is_some() {
            let local = Verdict {
                host: up(ip, UpReason::LocalInterface),
                errors: 0,
            };
            collect(&mut verdicts, Some(local));
            continue;
        }
        let slot = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            slot = Arc::clone(&host_slots).acquire_owned() => slot,
        };
        let Ok(slot) = slot else { break };
        let prober = Arc::clone(&prober);
        tasks.spawn(async move {
            let _slot = slot;
            prober.probe_host(ip).await
        });
        while let Some(done) = tasks.try_join_next() {
            collect(&mut verdicts, done.ok().flatten());
        }
    }
    while let Some(done) = tasks.join_next().await {
        collect(&mut verdicts, done.ok().flatten());
    }

    let probe_errors = verdicts.iter().map(|v| v.errors).sum();
    let mut hosts: Vec<Host> = verdicts.into_iter().map(|v| v.host).collect();
    hosts.sort_unstable_by_key(|h| h.ip);
    ProbeSummary {
        hosts,
        probe_errors,
    }
}

impl Prober {
    /// Prueba los puertos de descubrimiento en paralelo y se detiene en la primera
    /// respuesta concluyente. `None` si la operación se canceló antes de concluir.
    async fn probe_host(self: Arc<Self>, ip: Ipv4Addr) -> Option<Verdict> {
        let mut probes = JoinSet::new();
        for &port in self.ports {
            let prober = Arc::clone(&self);
            probes.spawn(async move { (port, prober.probe(SocketAddrV4::new(ip, port)).await) });
        }

        let mut errors = 0;
        let mut unreachable = false;
        while let Some(joined) = probes.join_next().await {
            let Ok((port, outcome)) = joined else {
                continue;
            };
            let reason = match outcome? {
                ProbeOutcome::Open { .. } => UpReason::TcpOpen { port },
                ProbeOutcome::Refused { .. } => UpReason::TcpRefused { port },
                ProbeOutcome::Unreachable => {
                    unreachable = true;
                    break;
                }
                ProbeOutcome::Timeout => continue,
                ProbeOutcome::Error(kind) => {
                    debug!(%ip, port, ?kind, "error local en la sonda");
                    errors += 1;
                    continue;
                }
            };
            debug!(%ip, %reason, "host activo");
            // Al salir, `probes` se destruye y aborta las sondas pendientes.
            return Some(Verdict {
                host: up(ip, reason),
                errors,
            });
        }

        // Si todas las sondas fallaron por errores locales no se puede concluir nada.
        let status = if !unreachable && errors == self.ports.len() {
            HostStatus::Unknown
        } else {
            HostStatus::Down
        };
        Some(Verdict {
            host: Host::new(ip, status),
            errors,
        })
    }

    /// Una sonda con permiso de concurrencia y hueco de velocidad. `None` si se cancela.
    async fn probe(&self, addr: SocketAddrV4) -> Option<ProbeOutcome> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => None,
            outcome = async {
                let _permit = self.connections.acquire().await.ok()?;
                self.limiter.acquire().await;
                Some(tcp_probe(addr, self.timeout).await)
            } => outcome,
        }
    }
}

/// Completa los hosts con MAC, fabricante y rol de gateway. No genera tráfico.
///
/// Un host sin respuesta TCP que figura en la caché ARP se considera activo: existe en la
/// red local aunque filtre todos los puertos.
pub fn enrich(hosts: &mut [Host], context: &NetworkContext, arp: &[ArpEntry], oui: &OuiDb) {
    let gateway = context.gateway.as_ref().map(|gw| gw.ip);
    for host in hosts {
        if let Some(iface) = context.interface_with_ip(host.ip) {
            host.mac = iface.mac;
        } else if let Some(entry) = arp.iter().find(|entry| entry.ip == host.ip) {
            host.mac = Some(entry.mac);
            if host.status != HostStatus::Up {
                host.status = HostStatus::Up;
                host.up_reason = Some(UpReason::ArpCache);
            }
        }
        host.vendor = host.mac.and_then(|mac| oui.lookup(mac));
        host.is_gateway = gateway == Some(host.ip);
    }
}

fn up(ip: Ipv4Addr, reason: UpReason) -> Host {
    let mut host = Host::new(ip, HostStatus::Up);
    host.up_reason = Some(reason);
    host
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{Gateway, MacAddress, NetworkInterface};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn config() -> ScanConfig {
        ScanConfig::new(64, 1_000, 5_000, 256).unwrap()
    }

    fn lan_context() -> NetworkContext {
        NetworkContext {
            interfaces: vec![NetworkInterface {
                name: "eth0".into(),
                ip: ip("192.168.1.100"),
                network: "192.168.1.0/24".parse().unwrap(),
                mac: Some(MacAddress::new([0x00, 0x50, 0x56, 0, 0, 1])),
                is_up: true,
                is_loopback: false,
            }],
            gateway: Some(Gateway {
                ip: ip("192.168.1.1"),
                interface: "eth0".into(),
            }),
        }
    }

    #[tokio::test]
    async fn loopback_responde_a_las_sondas() {
        // En Linux todo 127.0.0.0/8 es local: cada puerto responde abierto o con RST.
        let hosts = [ip("127.0.0.2"), ip("127.0.0.3"), ip("127.0.0.4")];
        let summary = probe_hosts(
            &hosts,
            &NetworkContext::default(),
            &config(),
            &CancellationToken::new(),
            &Progress::new(),
        )
        .await;
        assert_eq!(summary.hosts.len(), 3);
        assert_eq!(summary.probe_errors, 0);
        for host in &summary.hosts {
            assert_eq!(host.status, HostStatus::Up, "{}", host.ip);
            assert!(matches!(
                host.up_reason,
                Some(UpReason::TcpOpen { .. } | UpReason::TcpRefused { .. })
            ));
        }
        assert!(
            summary.hosts.windows(2).all(|w| w[0].ip < w[1].ip),
            "ordenados"
        );
    }

    #[tokio::test]
    async fn interfaz_local_no_se_sondea() {
        let summary = probe_hosts(
            &[ip("192.168.1.100")],
            &lan_context(),
            &config(),
            &CancellationToken::new(),
            &Progress::new(),
        )
        .await;
        assert_eq!(summary.hosts[0].up_reason, Some(UpReason::LocalInterface));
    }

    #[tokio::test]
    async fn cancelacion_previa_no_sondea_nada() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let summary = probe_hosts(
            &[ip("127.0.0.2")],
            &lan_context(),
            &config(),
            &cancel,
            &Progress::new(),
        )
        .await;
        assert!(summary.hosts.is_empty());
    }

    #[test]
    fn enriquece_con_arp_oui_y_gateway() {
        let ctx = lan_context();
        let mut hosts = vec![
            up(ip("192.168.1.1"), UpReason::TcpOpen { port: 80 }),
            Host::new(ip("192.168.1.103"), HostStatus::Down),
            Host::new(ip("192.168.1.150"), HostStatus::Down),
            up(ip("192.168.1.100"), UpReason::LocalInterface),
        ];
        let arp = vec![
            ArpEntry {
                ip: ip("192.168.1.1"),
                mac: "48:22:54:7f:08:58".parse().unwrap(),
                device: "eth0".into(),
            },
            ArpEntry {
                ip: ip("192.168.1.103"),
                mac: "46:91:80:68:7e:e4".parse().unwrap(),
                device: "eth0".into(),
            },
        ];
        let oui = OuiDb::parse(
            super::super::oui::OuiSource::Builtin,
            "48-22-54   (hex)\t\tTP-Link Systems Inc\n00-50-56   (hex)\t\tVMware, Inc.\n",
        );
        enrich(&mut hosts, &ctx, &arp, &oui);

        assert!(hosts[0].is_gateway);
        assert_eq!(hosts[0].vendor.as_deref(), Some("TP-Link Systems Inc"));
        assert_eq!(
            hosts[0].up_reason,
            Some(UpReason::TcpOpen { port: 80 }),
            "se conserva"
        );

        assert_eq!(
            hosts[1].status,
            HostStatus::Up,
            "activo por ARP aunque filtre TCP"
        );
        assert_eq!(hosts[1].up_reason, Some(UpReason::ArpCache));
        assert_eq!(
            hosts[1].vendor.as_deref(),
            Some(super::super::oui::LOCALLY_ADMINISTERED)
        );

        assert_eq!(hosts[2].status, HostStatus::Down);
        assert!(hosts[2].mac.is_none());

        assert_eq!(
            hosts[3].vendor.as_deref(),
            Some("VMware, Inc."),
            "MAC de la interfaz"
        );
        assert!(!hosts[3].is_gateway);
    }
}
