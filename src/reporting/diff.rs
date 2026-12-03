//! Comparación entre dos auditorías: qué apareció y qué desapareció.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::core::model::{ScanReport, Severity};

/// Hallazgo identificado de forma estable entre auditorías.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct FindingKey {
    /// Host.
    pub host: Ipv4Addr,
    /// Puerto.
    pub port: Option<u16>,
    /// Regla.
    pub id: String,
    /// Severidad.
    pub severity: Severity,
    /// Título.
    pub title: String,
}

/// Cambio de servicio en un puerto que sigue abierto.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ServiceChange {
    /// Host.
    pub host: Ipv4Addr,
    /// Puerto.
    pub port: u16,
    /// Servicio antes.
    pub before: String,
    /// Servicio después.
    pub after: String,
}

/// Diferencias entre dos auditorías (`old` → `new`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditDiff {
    /// Hosts activos nuevos.
    pub hosts_added: Vec<Ipv4Addr>,
    /// Hosts que ya no están activos.
    pub hosts_removed: Vec<Ipv4Addr>,
    /// Puertos abiertos nuevos.
    pub ports_opened: Vec<(Ipv4Addr, u16)>,
    /// Puertos que dejaron de estar abiertos.
    pub ports_closed: Vec<(Ipv4Addr, u16)>,
    /// Servicios que cambiaron de producto o versión.
    pub services_changed: Vec<ServiceChange>,
    /// Hallazgos nuevos.
    pub findings_new: Vec<FindingKey>,
    /// Hallazgos resueltos.
    pub findings_resolved: Vec<FindingKey>,
}

impl AuditDiff {
    /// Indica si no hay cambios.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Compara dos auditorías. Solo es significativo si cubren el mismo alcance.
#[must_use]
pub fn compare(old: &ScanReport, new: &ScanReport) -> AuditDiff {
    let hosts = |r: &ScanReport| -> BTreeSet<Ipv4Addr> { r.hosts_up().map(|h| h.ip).collect() };
    let ports = |r: &ScanReport| -> BTreeSet<(Ipv4Addr, u16)> {
        r.hosts
            .iter()
            .flat_map(|h| h.ports.iter().map(move |p| (h.ip, p.port)))
            .collect()
    };
    let findings = |r: &ScanReport| -> BTreeSet<FindingKey> {
        r.findings
            .iter()
            .map(|f| FindingKey {
                host: f.host,
                port: f.port,
                id: f.id.clone(),
                severity: f.severity,
                title: f.title.clone(),
            })
            .collect()
    };
    let (old_hosts, new_hosts) = (hosts(old), hosts(new));
    let (old_ports, new_ports) = (ports(old), ports(new));
    let (old_findings, new_findings) = (findings(old), findings(new));

    let service_of = |r: &ScanReport, ip: Ipv4Addr, port: u16| -> Option<String> {
        r.hosts
            .iter()
            .find(|h| h.ip == ip)?
            .ports
            .iter()
            .find(|p| p.port == port)?
            .service
            .as_ref()
            .map(crate::core::model::Service::display_name)
    };
    let services_changed = old_ports
        .intersection(&new_ports)
        .filter_map(|&(ip, port)| {
            let (before, after) = (service_of(old, ip, port)?, service_of(new, ip, port)?);
            (before != after).then_some(ServiceChange {
                host: ip,
                port,
                before,
                after,
            })
        })
        .collect();

    AuditDiff {
        hosts_added: new_hosts.difference(&old_hosts).copied().collect(),
        hosts_removed: old_hosts.difference(&new_hosts).copied().collect(),
        ports_opened: new_ports.difference(&old_ports).copied().collect(),
        ports_closed: old_ports.difference(&new_ports).copied().collect(),
        services_changed,
        findings_new: new_findings.difference(&old_findings).cloned().collect(),
        findings_resolved: old_findings.difference(&new_findings).cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::Stage;
    use crate::core::model::*;
    use chrono::Utc;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn host(last: u8, ports: &[(u16, &str)]) -> Host {
        let mut h = Host::new(ip(last), HostStatus::Up);
        for (port, version) in ports {
            let mut p = PortResult::open(*port, None);
            p.service = Some(Service {
                name: "ssh".into(),
                product: Some("OpenSSH".into()),
                version: Some((*version).into()),
                banner: None,
                tls: false,
                confidence: Confidence::saturating(95),
            });
            h.ports.push(p);
        }
        h
    }

    fn report(hosts: Vec<Host>, findings: &[(&str, u8)]) -> ScanReport {
        ScanReport {
            schema_version: 1,
            tool_version: "0".into(),
            command: "audit".into(),
            targets: vec![],
            started_at: Utc::now(),
            finished_at: Utc::now(),
            interrupted: false,
            stages: vec![Stage::SecurityAssessment],
            network: NetworkContext::default(),
            hosts_probed: 3,
            ports_per_host: 2,
            hosts,
            findings: findings
                .iter()
                .map(|(id, last)| Finding {
                    id: (*id).into(),
                    title: (*id).into(),
                    description: String::new(),
                    severity: Severity::High,
                    status: FindingStatus::Confirmed,
                    host: ip(*last),
                    port: None,
                    evidence: vec![],
                    cves: vec![],
                    recommendation: String::new(),
                })
                .collect(),
            warnings: vec![],
        }
    }

    #[test]
    fn detecta_todos_los_cambios() {
        let old = report(
            vec![host(1, &[(22, "8.9p1"), (23, "x")]), host(2, &[])],
            &[("TELNET", 1)],
        );
        let new = report(
            vec![host(1, &[(22, "9.8p1"), (80, "y")]), host(3, &[])],
            &[("HTTP", 1)],
        );
        let diff = compare(&old, &new);
        assert_eq!(diff.hosts_added, [ip(3)]);
        assert_eq!(diff.hosts_removed, [ip(2)]);
        assert_eq!(diff.ports_opened, [(ip(1), 80)]);
        assert_eq!(diff.ports_closed, [(ip(1), 23)]);
        assert_eq!(diff.services_changed.len(), 1);
        assert_eq!(diff.services_changed[0].after, "OpenSSH 9.8p1");
        assert_eq!(diff.findings_new[0].id, "HTTP");
        assert_eq!(diff.findings_resolved[0].id, "TELNET");
    }

    #[test]
    fn sin_cambios() {
        let r = report(vec![host(1, &[(22, "9.8p1")])], &[("A", 1)]);
        assert!(compare(&r, &r).is_empty());
    }
}
