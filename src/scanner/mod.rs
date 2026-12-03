//! Escáner de puertos TCP (fase 3).
//!
//! Responsabilidad: comprobar el estado de cada par host:puerto mediante conexiones TCP
//! completas (sin paquetes crudos ni privilegios de root).
//!
//! - [`probe`]: la sonda TCP connect, compartida con el descubrimiento.
//! - [`scan_ports`]: recorre los pares host:puerto **por puerto** (un puerto en todos los
//!   hosts, luego el siguiente) para repartir la carga entre equipos, con semáforo de
//!   concurrencia, [`RateLimiter`], timeout por conexión y cancelación cooperativa.
//!
//! Clasificación: conexión aceptada → `Open`; RST → `Closed`; timeout o inalcanzable →
//! `Filtered`. Solo se conservan los puertos abiertos; el resto se resume en
//! [`PortSummary`].

pub mod probe;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::core::config::ScanConfig;
use crate::core::model::{PortResult, PortSummary};
use crate::core::progress::Progress;
use crate::core::throttle::RateLimiter;
use probe::{ProbeOutcome, tcp_probe};

/// Resultado del escaneo de un host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPorts {
    /// Puertos abiertos, ordenados.
    pub open: Vec<PortResult>,
    /// Recuento por estado.
    pub summary: PortSummary,
    /// Primer puerto que respondió con RST (evidencia de actividad sin puertos abiertos).
    pub first_closed: Option<u16>,
}

/// Resultado del escaneo.
#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    /// Resultados por host (solo hosts con al menos una sonda concluida).
    pub hosts: HashMap<Ipv4Addr, HostPorts>,
    /// Sondas que fallaron por errores locales.
    pub probe_errors: usize,
}

/// Escanea `ports` en `hosts`.
///
/// Si se cancela, devuelve lo escaneado hasta ese momento.
pub async fn scan_ports(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    config: &ScanConfig,
    cancel: &CancellationToken,
    progress: &Progress,
) -> ScanOutcome {
    let total = hosts.len() as u64 * ports.len() as u64;
    progress.start(crate::core::engine::Stage::PortScan, total);

    // El permiso se obtiene antes de crear la tarea: como mucho `concurrency` tareas vivas.
    let connections = Arc::new(Semaphore::new(config.concurrency()));
    let limiter = Arc::new(RateLimiter::new(config.rate_per_sec()));
    let mut tasks = JoinSet::new();
    let mut outcome = ScanOutcome::default();

    'ports: for &port in ports {
        for &ip in hosts {
            let permit = tokio::select! {
                biased;
                () = cancel.cancelled() => break 'ports,
                permit = Arc::clone(&connections).acquire_owned() => permit,
            };
            let Ok(permit) = permit else { break 'ports };
            let (limiter, cancel, timeout) =
                (Arc::clone(&limiter), cancel.clone(), config.timeout());
            tasks.spawn(async move {
                let _permit = permit;
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => None,
                    result = async {
                        limiter.acquire().await;
                        tcp_probe(SocketAddrV4::new(ip, port), timeout).await
                    } => Some(result),
                };
                (ip, port, result)
            });
            while let Some(done) = tasks.try_join_next() {
                record(&mut outcome, done.ok(), progress);
            }
        }
    }
    while let Some(done) = tasks.join_next().await {
        record(&mut outcome, done.ok(), progress);
    }
    for host in outcome.hosts.values_mut() {
        host.open.sort_unstable_by_key(|p| p.port);
    }
    outcome
}

fn record(
    outcome: &mut ScanOutcome,
    done: Option<(Ipv4Addr, u16, Option<ProbeOutcome>)>,
    progress: &Progress,
) {
    let Some((ip, port, Some(result))) = done else {
        return;
    };
    progress.advance(1);
    let host = outcome.hosts.entry(ip).or_default();
    host.summary.scanned += 1;
    match result {
        ProbeOutcome::Open { rtt } => {
            debug!(%ip, port, "puerto abierto");
            progress.found();
            host.summary.open += 1;
            let latency = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
            host.open.push(PortResult::open(port, Some(latency)));
        }
        ProbeOutcome::Refused { .. } => {
            host.summary.closed += 1;
            host.first_closed.get_or_insert(port);
        }
        ProbeOutcome::Timeout | ProbeOutcome::Unreachable => host.summary.filtered += 1,
        ProbeOutcome::Error(kind) => {
            debug!(%ip, port, ?kind, "error local en la sonda");
            host.summary.errors += 1;
            outcome.probe_errors += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::PortState;
    use tokio::net::TcpListener;

    fn config() -> ScanConfig {
        ScanConfig::new(128, 1_000, 20_000, 256).unwrap()
    }

    #[tokio::test]
    async fn distingue_abiertos_y_cerrados() {
        let open = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let open_port = open.local_addr().unwrap().port();
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let progress = Progress::new();
        let result = scan_ports(
            &[Ipv4Addr::LOCALHOST],
            &[closed_port, open_port],
            &config(),
            &CancellationToken::new(),
            &progress,
        )
        .await;
        let host = &result.hosts[&Ipv4Addr::LOCALHOST];
        assert_eq!(host.open.len(), 1);
        assert_eq!(host.open[0].port, open_port);
        assert_eq!(host.open[0].state, PortState::Open);
        assert_eq!(
            host.summary,
            PortSummary {
                scanned: 2,
                open: 1,
                closed: 1,
                filtered: 0,
                errors: 0
            }
        );
        let snap = progress.snapshot();
        assert_eq!((snap.done, snap.total, snap.found), (2, 2, 1));
    }

    #[tokio::test]
    async fn muchos_puertos_y_hosts() {
        let hosts = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
        let ports: Vec<u16> = (40_000..40_300).collect();
        let result = scan_ports(
            &hosts,
            &ports,
            &config(),
            &CancellationToken::new(),
            &Progress::new(),
        )
        .await;
        for ip in hosts {
            assert_eq!(result.hosts[&ip].summary.scanned, 300);
        }
    }

    #[tokio::test]
    async fn cancelacion_previa() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = scan_ports(
            &[Ipv4Addr::LOCALHOST],
            &[1, 2, 3],
            &config(),
            &cancel,
            &Progress::new(),
        )
        .await;
        assert!(result.hosts.is_empty());
    }
}
