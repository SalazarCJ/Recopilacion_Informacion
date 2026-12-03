//! Motor de orquestación: el único punto de entrada para ejecutar operaciones.
//!
//! Todos los comandos (CLI y, más adelante, TUI) construyen un [`ScanRequest`] y lo pasan
//! por el mismo flujo:
//!
//! 1. [`Engine::plan`]: autoriza cada objetivo contra el [`Scope`], expande los hosts,
//!    comprueba límites y produce un [`ScanPlan`] inmutable. No envía tráfico.
//! 2. [`Engine::execute`]: ejecuta las etapas del plan en orden. Cada etapa la aporta su
//!    módulo (`discovery`, `scanner`, `fingerprint`, `protocols`, `security`).
//!
//! El motor es la raíz de composición: es la única parte de `core` que depende de los
//! módulos de cada etapa.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::config::ScanConfig;
use super::error::{NetHunterError, Result};
use super::model::{Host, HostStatus, NetworkContext, REPORT_SCHEMA_VERSION, ScanReport, UpReason};
use super::ports::PortList;
use super::progress::Progress;
use super::scope::{Scope, ScopeSource};
use super::target::{TargetSpec, expand_targets};
use crate::discovery::{self, oui::OuiDb, oui::OuiSource};
use crate::security::catalog::Catalog;
use crate::{fingerprint, protocols, scanner, security};

/// Etapa del pipeline de análisis (en orden de ejecución).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Descubrimiento de hosts activos.
    Discovery,
    /// Escaneo de puertos TCP.
    PortScan,
    /// Identificación de servicios y versiones.
    ServiceDetection,
    /// Análisis de HTTP, TLS y DNS.
    ProtocolAnalysis,
    /// Evaluación de riesgos y correlación CVE.
    SecurityAssessment,
}

impl Stage {
    /// Todas las etapas, en orden de ejecución.
    pub const ALL: [Self; 5] = [
        Self::Discovery,
        Self::PortScan,
        Self::ServiceDetection,
        Self::ProtocolAnalysis,
        Self::SecurityAssessment,
    ];

    /// Posición en [`Stage::ALL`].
    #[must_use]
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// Inversa de [`Stage::index`].
    #[must_use]
    pub fn from_index(index: u8) -> Option<Self> {
        Self::ALL.get(usize::from(index)).copied()
    }

    /// Indica si la etapa necesita una lista de puertos.
    #[must_use]
    pub const fn needs_ports(self) -> bool {
        !matches!(self, Self::Discovery)
    }

    /// Nombre legible.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Discovery => "descubrimiento de hosts",
            Self::PortScan => "escaneo de puertos TCP",
            Self::ServiceDetection => "detección de servicios",
            Self::ProtocolAnalysis => "análisis de protocolos",
            Self::SecurityAssessment => "evaluación de seguridad",
        }
    }
}

#[cfg(test)]
#[test]
fn etapas_por_perfil() {
    assert_eq!(stages_for("scan", false), [Stage::Discovery]);
    assert_eq!(
        stages_for("scan", true),
        [Stage::Discovery, Stage::PortScan]
    );
    assert_eq!(stages_for("ports", false), [Stage::PortScan]);
    assert_eq!(stages_for("audit", false), Stage::ALL);
}

/// Etapas de cada perfil de operación (`scan`, `ports`, `services`, `audit`). `with_ports`
/// solo afecta a `scan`, que por defecto se limita al descubrimiento.
#[must_use]
pub fn stages_for(command: &str, with_ports: bool) -> Vec<Stage> {
    match command {
        "scan" if with_ports => vec![Stage::Discovery, Stage::PortScan],
        "ports" => vec![Stage::PortScan],
        "services" => vec![Stage::PortScan, Stage::ServiceDetection],
        "audit" => Stage::ALL.to_vec(),
        _ => vec![Stage::Discovery],
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Petición de operación, independiente de la interfaz que la origina.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// Comando u origen de la operación (`scan`, `audit`, `tui`…), para el historial.
    pub command: String,
    /// Objetivos a analizar.
    pub targets: Vec<TargetSpec>,
    /// Objetivos a excluir.
    pub excludes: Vec<TargetSpec>,
    /// Puertos (obligatorio si alguna etapa los necesita).
    pub ports: Option<PortList>,
    /// Etapas a ejecutar.
    pub stages: Vec<Stage>,
    /// Parámetros de ejecución.
    pub config: ScanConfig,
}

/// Plan validado y listo para ejecutar.
#[derive(Debug, Clone, Serialize)]
pub struct ScanPlan {
    /// Comando u origen de la operación.
    pub command: String,
    /// Origen del alcance con el que se autorizó.
    pub scope: ScopeSource,
    /// Objetivos solicitados.
    pub targets: Vec<TargetSpec>,
    /// Objetivos excluidos.
    pub excludes: Vec<TargetSpec>,
    /// Hosts resultantes, ordenados y sin duplicados.
    pub hosts: Vec<Ipv4Addr>,
    /// Puertos a escanear.
    pub ports: Option<PortList>,
    /// Etapas, ordenadas y sin duplicados.
    pub stages: Vec<Stage>,
    /// Parámetros de ejecución.
    pub config: ScanConfig,
    /// Conexiones TCP previstas (hosts × puertos).
    pub estimated_connections: u64,
    /// Duración mínima según el límite de velocidad, en segundos.
    pub estimated_min_duration_secs: u64,
}

/// Motor de NetHunter.
#[derive(Debug, Clone)]
pub struct Engine {
    scope: Scope,
    oui: Arc<OuiDb>,
    catalog: Arc<Catalog>,
}

impl Engine {
    /// Crea un motor que solo operará dentro de `scope`, con la tabla OUI embebida.
    #[must_use]
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            oui: Arc::new(OuiDb::builtin()),
            catalog: Arc::new(Catalog::embedded().unwrap_or_default()),
        }
    }

    /// Carga la base de datos OUI (`oui_db` o la del sistema) y el catálogo CVE/EOL
    /// embebido, ampliado con `cve_db` si se indica. La lectura de archivos se hace fuera
    /// del hilo asíncrono.
    ///
    /// # Errors
    ///
    /// Archivo OUI o catálogo inválidos.
    pub async fn load_resources(
        self,
        oui_db: Option<PathBuf>,
        cve_db: Option<PathBuf>,
    ) -> Result<Self> {
        let (oui, catalog) = tokio::task::spawn_blocking(move || -> Result<(OuiDb, Catalog)> {
            let oui = OuiDb::locate(oui_db.as_deref())?;
            let mut catalog = Catalog::embedded()?;
            if let Some(path) = &cve_db {
                catalog.extend_from_file(path)?;
            }
            Ok((oui, catalog))
        })
        .await
        .map_err(|err| NetHunterError::Io(std::io::Error::other(err.to_string())))??;
        tracing::info!(
            oui = oui.len(),
            catalog = catalog.len(),
            "recursos cargados"
        );
        Ok(self.with_oui(oui).with_catalog(catalog))
    }

    /// Sustituye el catálogo CVE/EOL.
    #[must_use]
    pub fn with_catalog(mut self, catalog: Catalog) -> Self {
        self.catalog = Arc::new(catalog);
        self
    }

    /// Sustituye la base de datos OUI (ver [`OuiDb::locate`]).
    #[must_use]
    pub fn with_oui(mut self, oui: OuiDb) -> Self {
        self.oui = Arc::new(oui);
        self
    }

    /// Alcance autorizado del motor.
    #[must_use]
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Valida la petición y construye el plan. No genera tráfico de red.
    ///
    /// # Errors
    ///
    /// - [`NetHunterError::Unauthorized`] si algún objetivo está fuera de alcance.
    /// - [`NetHunterError::TooManyHosts`] / [`NetHunterError::NoHostsLeft`] según la expansión.
    /// - [`NetHunterError::InvalidConfig`] si no hay etapas o faltan los puertos.
    pub fn plan(&self, request: ScanRequest) -> Result<ScanPlan> {
        let ScanRequest {
            command,
            targets,
            excludes,
            ports,
            mut stages,
            config,
        } = request;

        stages.sort_unstable();
        stages.dedup();
        if stages.is_empty() {
            return Err(NetHunterError::InvalidConfig(
                "no se indicó ninguna etapa".into(),
            ));
        }
        if targets.is_empty() {
            return Err(NetHunterError::InvalidConfig(
                "no se indicó ningún objetivo".into(),
            ));
        }
        if ports.is_none() && stages.iter().any(|s| s.needs_ports()) {
            return Err(NetHunterError::InvalidConfig(
                "las etapas solicitadas necesitan una lista de puertos".into(),
            ));
        }
        for target in &targets {
            self.scope.authorize(target)?;
        }

        let hosts = expand_targets(&targets, &excludes, config.max_hosts())?;
        let port_count = ports.as_ref().map_or(0, PortList::len);
        let estimated_connections = hosts.len() as u64 * port_count as u64;
        let estimated_min_duration_secs =
            estimated_connections.div_ceil(u64::from(config.rate_per_sec()));

        Ok(ScanPlan {
            command,
            scope: self.scope.source().clone(),
            targets,
            excludes,
            hosts,
            ports,
            stages,
            config,
            estimated_connections,
            estimated_min_duration_secs,
        })
    }

    /// Ejecuta un plan.
    ///
    /// # Errors
    ///
    /// Reservado para errores fatales de una etapa. Las etapas actuales no fallan: los
    /// problemas del entorno (sin caché ARP, sondas con errores locales…) se registran como
    /// avisos en [`ScanReport::warnings`].
    ///
    /// La cancelación mediante `cancel` no es un error: devuelve el informe parcial con
    /// `interrupted = true`.
    pub async fn execute(
        &self,
        plan: &ScanPlan,
        cancel: &CancellationToken,
        progress: &Progress,
    ) -> Result<ScanReport> {
        let started_at = Utc::now();
        let mut warnings = Vec::new();
        let network = discovery::interfaces::network_context(&mut warnings);
        let discovered = plan.stages.contains(&Stage::Discovery);

        let mut hosts = if discovered {
            self.run_discovery(plan, &network, cancel, progress, &mut warnings)
                .await
        } else {
            plan.hosts
                .iter()
                .map(|&ip| Host::new(ip, HostStatus::Unknown))
                .collect()
        };

        if plan.stages.contains(&Stage::PortScan) && !cancel.is_cancelled() {
            let errors = run_port_scan(&mut hosts, plan, cancel, progress).await;
            push_probe_errors(&mut warnings, errors);
            if !discovered {
                self.enrich_after_scan(&mut hosts, &network, &mut warnings);
            }
        }

        if plan.stages.contains(&Stage::ServiceDetection) && !cancel.is_cancelled() {
            fingerprint::identify_services(&mut hosts, &plan.config, cancel, progress).await;
        }
        if plan.stages.contains(&Stage::ProtocolAnalysis) && !cancel.is_cancelled() {
            protocols::analyze(&mut hosts, &plan.config, cancel, progress).await;
        }
        let findings = if plan.stages.contains(&Stage::SecurityAssessment) {
            progress.start(Stage::SecurityAssessment, hosts.len() as u64);
            let findings = security::assess(&hosts, &self.catalog, Utc::now());
            progress.advance(hosts.len() as u64);
            findings
        } else {
            Vec::new()
        };

        let hosts_probed = if discovered {
            hosts.len()
        } else {
            hosts.iter().filter(|h| h.port_summary.is_some()).count()
        };
        hosts.retain(|host| host.status != HostStatus::Down);

        Ok(ScanReport {
            schema_version: REPORT_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            command: plan.command.clone(),
            targets: plan.targets.iter().map(ToString::to_string).collect(),
            started_at,
            finished_at: Utc::now(),
            interrupted: cancel.is_cancelled(),
            stages: plan.stages.clone(),
            network,
            hosts_probed,
            ports_per_host: plan.ports.as_ref().map_or(0, PortList::len),
            hosts,
            findings,
            warnings,
        })
    }

    async fn run_discovery(
        &self,
        plan: &ScanPlan,
        network: &NetworkContext,
        cancel: &CancellationToken,
        progress: &Progress,
        warnings: &mut Vec<String>,
    ) -> Vec<Host> {
        let outcome = discovery::discover(
            &plan.hosts,
            network,
            &plan.config,
            &self.oui,
            cancel,
            progress,
        )
        .await;
        if outcome.arp_unavailable {
            warnings.push(ARP_UNAVAILABLE.into());
        }
        self.push_oui_warning(warnings);
        push_probe_errors(warnings, outcome.probe_errors);
        outcome.hosts
    }

    /// Sin etapa de descubrimiento, la MAC y el fabricante se obtienen tras el escaneo.
    fn enrich_after_scan(
        &self,
        hosts: &mut [Host],
        network: &NetworkContext,
        warnings: &mut Vec<String>,
    ) {
        let arp = discovery::arp::read_arp_table();
        if arp.is_none() {
            warnings.push(ARP_UNAVAILABLE.into());
        }
        // Solo se enriquecen los hosts escaneados: los no alcanzados por una cancelación
        // no deben aparecer como activos por estar en la caché ARP.
        let (mut scanned, _): (Vec<&mut Host>, Vec<&mut Host>) =
            hosts.iter_mut().partition(|h| h.port_summary.is_some());
        for host in &mut scanned {
            discovery::hosts::enrich(
                std::slice::from_mut(*host),
                network,
                arp.as_deref().unwrap_or_default(),
                &self.oui,
            );
        }
        self.push_oui_warning(warnings);
    }

    fn push_oui_warning(&self, warnings: &mut Vec<String>) {
        if self.oui.source() == &OuiSource::Builtin {
            warnings.push(
                "no se encontró una base de datos OUI del sistema (p. ej. paquete hwdata); \
                 se usa una tabla mínima. Indique una con --oui-db"
                    .into(),
            );
        }
    }
}

const ARP_UNAVAILABLE: &str = "la caché ARP no está disponible (solo Linux): no se obtendrán MAC";

fn push_probe_errors(warnings: &mut Vec<String>, errors: usize) {
    if errors > 0 {
        warnings.push(format!(
            "{errors} sondas fallaron por errores locales (p. ej. límite de descriptores); \
             reduzca --concurrency"
        ));
    }
}

/// Escanea los hosts no descartados y fusiona los resultados. Devuelve los errores locales.
async fn run_port_scan(
    hosts: &mut [Host],
    plan: &ScanPlan,
    cancel: &CancellationToken,
    progress: &Progress,
) -> usize {
    let Some(ports) = &plan.ports else { return 0 };
    let targets: Vec<Ipv4Addr> = hosts
        .iter()
        .filter(|h| h.status != HostStatus::Down)
        .map(|h| h.ip)
        .collect();
    let mut outcome =
        scanner::scan_ports(&targets, ports.ports(), &plan.config, cancel, progress).await;

    for host in hosts.iter_mut() {
        let Some(result) = outcome.hosts.remove(&host.ip) else {
            if host.status == HostStatus::Unknown {
                // No llegó a escanearse (cancelación): no hay evidencia.
                host.status = HostStatus::Down;
            }
            continue;
        };
        let summary = result.summary;
        if host.up_reason.is_none() {
            host.up_reason = match (result.open.first(), result.first_closed) {
                (Some(open), _) => Some(UpReason::TcpOpen { port: open.port }),
                (None, Some(port)) => Some(UpReason::TcpRefused { port }),
                (None, None) => None,
            };
        }
        if summary.open + summary.closed > 0 {
            host.status = HostStatus::Up;
        } else if host.status == HostStatus::Unknown && summary.errors < summary.scanned {
            host.status = HostStatus::Down;
        }
        host.ports = result.open;
        host.port_summary = Some(summary);
    }
    outcome.probe_errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::parse_targets;

    fn request(targets: &[&str], stages: Vec<Stage>, ports: Option<PortList>) -> ScanRequest {
        ScanRequest {
            command: "test".into(),
            targets: parse_targets(targets).unwrap(),
            excludes: Vec::new(),
            ports,
            stages,
            config: ScanConfig::default(),
        }
    }

    #[test]
    fn plan_calcula_estimaciones() {
        let engine = Engine::new(Scope::private_networks());
        let plan = engine
            .plan(request(
                &["192.168.1.0/24"],
                vec![Stage::PortScan, Stage::Discovery, Stage::PortScan],
                Some(PortList::top(100).unwrap()),
            ))
            .unwrap();
        assert_eq!(plan.hosts.len(), 254);
        assert_eq!(plan.stages, vec![Stage::Discovery, Stage::PortScan]);
        assert_eq!(plan.estimated_connections, 25_400);
        assert_eq!(plan.estimated_min_duration_secs, 26);
    }

    #[test]
    fn plan_rechaza_objetivos_fuera_de_alcance() {
        let engine = Engine::new(Scope::private_networks());
        let err = engine
            .plan(request(
                &["192.168.1.1", "8.8.8.8"],
                vec![Stage::Discovery],
                None,
            ))
            .unwrap_err();
        assert!(matches!(err, NetHunterError::Unauthorized { .. }));
    }

    #[test]
    fn plan_exige_puertos_si_la_etapa_los_necesita() {
        let engine = Engine::new(Scope::private_networks());
        let err = engine
            .plan(request(&["10.0.0.1"], vec![Stage::ServiceDetection], None))
            .unwrap_err();
        assert!(matches!(err, NetHunterError::InvalidConfig(_)));
    }

    #[test]
    fn plan_exige_etapas_y_objetivos() {
        let engine = Engine::new(Scope::private_networks());
        assert!(engine.plan(request(&["10.0.0.1"], vec![], None)).is_err());
        assert!(
            engine
                .plan(request(&[], vec![Stage::Discovery], None))
                .is_err()
        );
    }

    #[tokio::test]
    async fn execute_descubre_hosts_en_loopback() {
        let engine = Engine::new(Scope::private_networks());
        let plan = engine
            .plan(request(&["127.0.0.1-3"], vec![Stage::Discovery], None))
            .unwrap();
        let report = engine
            .execute(&plan, &CancellationToken::new(), &Progress::new())
            .await
            .unwrap();
        assert!(!report.interrupted);
        assert_eq!(report.hosts_probed, 3);
        assert_eq!(report.hosts.len(), 3);
        assert_eq!(
            report.hosts[0].up_reason,
            Some(crate::core::model::UpReason::LocalInterface)
        );
        assert!(report.finished_at >= report.started_at);
    }

    #[tokio::test]
    async fn execute_cancelado_devuelve_informe_parcial() {
        let engine = Engine::new(Scope::private_networks());
        let plan = engine
            .plan(request(&["127.0.0.0/24"], vec![Stage::Discovery], None))
            .unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let report = engine
            .execute(&plan, &cancel, &Progress::new())
            .await
            .unwrap();
        assert!(report.interrupted);
        assert!(report.hosts.is_empty());
    }
}
