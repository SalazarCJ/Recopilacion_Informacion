//! Resumen ejecutivo: cifras clave, riesgo y prioridades en lenguaje no técnico.

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::core::model::{FindingStatus, ScanReport, Severity};
use crate::security::risk::{self, Risk};

/// Resumen ejecutivo de una auditoría.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutiveSummary {
    /// Hosts sondeados.
    pub hosts_probed: usize,
    /// Hosts activos.
    pub hosts_up: usize,
    /// Puertos abiertos.
    pub open_ports: usize,
    /// Hallazgos por severidad, de mayor a menor.
    pub by_severity: Vec<(Severity, usize)>,
    /// Hallazgos confirmados.
    pub confirmed: usize,
    /// Hallazgos potenciales (requieren verificación).
    pub potential: usize,
    /// Riesgo global.
    pub risk: Risk,
    /// Hosts con mayor riesgo.
    pub riskiest_hosts: Vec<(Ipv4Addr, Risk)>,
    /// Acciones prioritarias (títulos de los hallazgos más graves, sin repetir).
    pub priorities: Vec<String>,
    /// Conclusión en una frase.
    pub verdict: String,
}

/// Construye el resumen ejecutivo.
#[must_use]
pub fn summarize(report: &ScanReport) -> ExecutiveSummary {
    let by_severity = Severity::DESCENDING
        .iter()
        .map(|&sev| (sev, report.count_severity(sev)))
        .collect();
    let count = |status| {
        report
            .findings
            .iter()
            .filter(|f| f.status == status)
            .count()
    };
    let risk = risk::score(&report.findings);
    let mut priorities: Vec<String> = Vec::new();
    for finding in report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
    {
        let line = format!(
            "{} ({})",
            finding.title,
            finding.severity.label().to_lowercase()
        );
        if !priorities.contains(&line) {
            priorities.push(line);
        }
        if priorities.len() == 5 {
            break;
        }
    }
    ExecutiveSummary {
        hosts_probed: report.hosts_probed,
        hosts_up: report.hosts_up().count(),
        open_ports: report.open_port_count(),
        by_severity,
        confirmed: count(FindingStatus::Confirmed),
        potential: count(FindingStatus::Potential),
        risk,
        riskiest_hosts: risk::by_host(&report.findings)
            .into_iter()
            .take(5)
            .collect(),
        priorities,
        verdict: verdict(report, risk),
    }
}

fn verdict(report: &ScanReport, risk: Risk) -> String {
    let assessed = report
        .stages
        .contains(&crate::core::engine::Stage::SecurityAssessment);
    if !assessed {
        return "Inventario de red sin evaluación de seguridad (ejecute «audit» para evaluar riesgos).".into();
    }
    match risk.level {
        Severity::Critical => "Riesgo CRÍTICO: hay exposiciones que permiten comprometer sistemas; actúe de inmediato.",
        Severity::High => "Riesgo ALTO: corrija los hallazgos prioritarios en los próximos días.",
        Severity::Medium => "Riesgo MEDIO: planifique la corrección de los hallazgos en el corto plazo.",
        Severity::Low => "Riesgo BAJO: mejoras de configuración recomendadas.",
        Severity::Info => "Sin hallazgos de riesgo en el alcance analizado.",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::Stage;
    use crate::core::model::{Finding, NetworkContext};
    use chrono::Utc;

    fn finding(id: &str, severity: Severity, status: FindingStatus) -> Finding {
        Finding {
            id: id.into(),
            title: format!("Título {id}"),
            description: String::new(),
            severity,
            status,
            host: Ipv4Addr::new(10, 0, 0, 1),
            port: None,
            evidence: vec![],
            cves: vec![],
            recommendation: String::new(),
        }
    }

    pub(crate) fn report(findings: Vec<Finding>, stages: Vec<Stage>) -> ScanReport {
        ScanReport {
            schema_version: 1,
            tool_version: "0".into(),
            command: "audit".into(),
            targets: vec![],
            started_at: Utc::now(),
            finished_at: Utc::now(),
            interrupted: false,
            stages,
            network: NetworkContext::default(),
            hosts_probed: 1,
            ports_per_host: 0,
            hosts: vec![],
            findings,
            warnings: vec![],
        }
    }

    #[test]
    fn resumen_con_prioridades() {
        let r = report(
            vec![
                finding("A", Severity::Critical, FindingStatus::Confirmed),
                finding("B", Severity::Medium, FindingStatus::Potential),
                finding("B", Severity::Medium, FindingStatus::Potential),
                finding("C", Severity::Low, FindingStatus::Confirmed),
            ],
            vec![Stage::SecurityAssessment],
        );
        let s = summarize(&r);
        assert_eq!(s.priorities, ["Título A (crítico)", "Título B (medio)"]);
        assert_eq!((s.confirmed, s.potential), (2, 2));
        assert_eq!(s.risk.level, Severity::Critical);
        assert!(s.verdict.contains("CRÍTICO"));
        assert_eq!(s.by_severity[0], (Severity::Critical, 1));
    }

    #[test]
    fn inventario_sin_evaluacion() {
        let s = summarize(&report(vec![], vec![Stage::Discovery]));
        assert!(s.verdict.contains("audit"));
    }
}
