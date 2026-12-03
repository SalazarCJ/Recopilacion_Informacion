//! Descubrimiento de red (fase 2).
//!
//! Responsabilidad: determinar qué hosts del plan están activos y enriquecerlos con datos
//! de la red local, sin privilegios de root.
//!
//! - [`interfaces`]: interfaces IPv4 y gateway por defecto (sin tráfico).
//! - [`hosts`]: sondas TCP connect a [`hosts::DISCOVERY_PORTS`]; un puerto abierto o un RST
//!   demuestran que el host existe.
//! - [`arp`]: lectura de la caché ARP del kernel para obtener MAC (sin enviar ARP).
//! - [`oui`]: fabricante a partir de la MAC.
//!
//! Limitaciones: sin ICMP (requiere privilegios o configuración del sistema), las MAC solo
//! se obtienen en redes conectadas directamente y, de momento, sin resolución DNS inversa.

pub mod arp;
pub mod hosts;
pub mod interfaces;
pub mod oui;

use std::net::Ipv4Addr;

use tokio_util::sync::CancellationToken;

use crate::core::config::ScanConfig;
use crate::core::model::{Host, NetworkContext};
use crate::core::progress::Progress;
use oui::OuiDb;

/// Resultado del descubrimiento.
#[derive(Debug, Clone)]
pub struct DiscoveryOutcome {
    /// Hosts sondeados (activos, inactivos o indeterminados), ordenados por IP.
    pub hosts: Vec<Host>,
    /// Sondas fallidas por errores locales.
    pub probe_errors: usize,
    /// La caché ARP no estaba disponible: no hay MAC.
    pub arp_unavailable: bool,
}

/// Ejecuta el descubrimiento completo: sondeo, caché ARP y enriquecimiento.
pub async fn discover(
    hosts: &[Ipv4Addr],
    context: &NetworkContext,
    config: &ScanConfig,
    oui: &OuiDb,
    cancel: &CancellationToken,
    progress: &Progress,
) -> DiscoveryOutcome {
    let summary = hosts::probe_hosts(hosts, context, config, cancel, progress).await;
    let arp = arp::read_arp_table();
    let mut hosts = summary.hosts;
    hosts::enrich(&mut hosts, context, arp.as_deref().unwrap_or_default(), oui);
    DiscoveryOutcome {
        hosts,
        probe_errors: summary.probe_errors,
        arp_unavailable: arp.is_none(),
    }
}
