//! Clasificación de riesgo: puntuación 0–100 por host y global.
//!
//! Peso por severidad (crítico 40, alto 20, medio 8, bajo 2, informativo 0); los hallazgos
//! potenciales cuentan la mitad. La puntuación se satura en 100 y el nivel es la severidad
//! más alta entre los hallazgos confirmados, o la inmediatamente inferior si solo hay
//! potenciales.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::core::model::{Finding, FindingStatus, Severity};

/// Riesgo calculado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Risk {
    /// Puntuación 0–100.
    pub score: u8,
    /// Nivel cualitativo.
    pub level: Severity,
}

const fn weight(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 40,
        Severity::High => 20,
        Severity::Medium => 8,
        Severity::Low => 2,
        Severity::Info => 0,
    }
}

const fn one_below(severity: Severity) -> Severity {
    match severity {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

/// Riesgo de un conjunto de hallazgos.
pub fn score<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Risk {
    let mut total = 0u32;
    let mut level = Severity::Info;
    for finding in findings {
        let (points, effective) = match finding.status {
            FindingStatus::Confirmed => (weight(finding.severity), finding.severity),
            FindingStatus::Potential => (weight(finding.severity) / 2, one_below(finding.severity)),
            FindingStatus::Informational => (0, Severity::Info),
        };
        total = total.saturating_add(points);
        level = level.max(effective);
    }
    Risk {
        score: u8::try_from(total.min(100)).unwrap_or(100),
        level,
    }
}

/// Riesgo por host, ordenado de mayor a menor puntuación.
#[must_use]
pub fn by_host(findings: &[Finding]) -> Vec<(Ipv4Addr, Risk)> {
    let mut grouped: BTreeMap<Ipv4Addr, Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        grouped.entry(finding.host).or_default().push(finding);
    }
    let mut risks: Vec<(Ipv4Addr, Risk)> = grouped
        .into_iter()
        .map(|(ip, list)| (ip, score(list)))
        .collect();
    risks.sort_by(|a, b| b.1.score.cmp(&a.1.score).then(a.0.cmp(&b.0)));
    risks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity, status: FindingStatus, host: u8) -> Finding {
        Finding {
            id: "X".into(),
            title: String::new(),
            description: String::new(),
            severity,
            status,
            host: Ipv4Addr::new(10, 0, 0, host),
            port: None,
            evidence: vec![],
            cves: vec![],
            recommendation: String::new(),
        }
    }

    #[test]
    fn puntuacion_y_nivel() {
        assert_eq!(
            score([]),
            Risk {
                score: 0,
                level: Severity::Info
            }
        );
        let list = [
            finding(Severity::High, FindingStatus::Confirmed, 1),
            finding(Severity::Critical, FindingStatus::Potential, 1),
            finding(Severity::Low, FindingStatus::Confirmed, 1),
        ];
        assert_eq!(
            score(&list),
            Risk {
                score: 42,
                level: Severity::High
            }
        );
    }

    #[test]
    fn satura_en_100() {
        let list: Vec<_> = (0..5)
            .map(|_| finding(Severity::Critical, FindingStatus::Confirmed, 1))
            .collect();
        assert_eq!(
            score(&list),
            Risk {
                score: 100,
                level: Severity::Critical
            }
        );
    }

    #[test]
    fn agrupa_por_host() {
        let list = [
            finding(Severity::Low, FindingStatus::Confirmed, 1),
            finding(Severity::High, FindingStatus::Confirmed, 2),
        ];
        let risks = by_host(&list);
        assert_eq!(risks[0].0, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(risks[1].1.score, 2);
    }
}
