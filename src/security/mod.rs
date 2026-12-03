//! Evaluación de seguridad (fase 6).
//!
//! Responsabilidad: convertir las observaciones de las etapas anteriores en [`Finding`]
//! con severidad, grado de certeza, evidencias y recomendaciones. No genera tráfico.
//!
//! - [`rules`]: reglas de servicios, TLS, HTTP y DNS.
//! - [`catalog`]: correlación informativa con CVE y software fuera de soporte; una
//!   coincidencia por versión es siempre [`crate::core::model::FindingStatus::Potential`].
//! - [`risk`]: puntuación de riesgo por host y global.

pub mod catalog;
pub mod risk;
pub mod rules;
pub mod version;

use chrono::{DateTime, Utc};

use crate::core::model::{Finding, Host};
use catalog::Catalog;
use rules::PortContext;

/// Evalúa todos los puertos abiertos y devuelve los hallazgos ordenados por severidad
/// (de mayor a menor), host y puerto.
#[must_use]
pub fn assess(hosts: &[Host], catalog: &Catalog, now: DateTime<Utc>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for host in hosts {
        for port in &host.ports {
            let ctx = PortContext {
                host: host.ip,
                port,
                now,
            };
            findings.extend(rules::service_rules(&ctx));
            if let Some(tls) = &port.tls {
                findings.extend(rules::tls_rules(&ctx, tls));
            }
            if let Some(http) = &port.http {
                findings.extend(rules::http_rules(&ctx, http));
            }
            if let Some(dns) = &port.dns {
                findings.extend(rules::dns_rules(&ctx, dns));
            }
            findings.extend(rules::catalog_rules(&ctx, catalog));
        }
    }
    sort_findings(&mut findings);
    findings
}

/// Orden canónico: severidad descendente, luego host, puerto e identificador.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.host.cmp(&b.host))
            .then(a.port.cmp(&b.port))
            .then(a.id.cmp(&b.id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::*;
    use chrono::TimeZone;
    use std::net::Ipv4Addr;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap()
    }

    fn svc(
        name: &str,
        product: Option<&str>,
        version: Option<&str>,
        banner: Option<&str>,
        confidence: u8,
    ) -> Service {
        Service {
            name: name.into(),
            product: product.map(Into::into),
            version: version.map(Into::into),
            banner: banner.map(Into::into),
            tls: false,
            confidence: Confidence::saturating(confidence),
        }
    }

    fn host_with(ports: Vec<PortResult>) -> Host {
        let mut host = Host::new(Ipv4Addr::new(10, 0, 0, 5), HostStatus::Up);
        host.ports = ports;
        host
    }

    fn port(number: u16, service: Service) -> PortResult {
        let mut port = PortResult::open(number, None);
        port.service = Some(service);
        port
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn servicios_inseguros_y_cve_potencial() {
        let hosts = vec![host_with(vec![
            port(23, svc("telnet", None, None, None, 85)),
            port(
                22,
                svc(
                    "ssh",
                    Some("OpenSSH"),
                    Some("8.9p1"),
                    Some("SSH-2.0-OpenSSH_8.9p1"),
                    95,
                ),
            ),
            port(6379, svc("redis", Some("Redis"), None, Some("+PONG"), 95)),
        ])];
        let findings = assess(&hosts, &Catalog::embedded().unwrap(), now());
        assert_eq!(
            ids(&findings),
            [
                "NH-SVC-004",
                "NH-CVE-2024-6387",
                "NH-SVC-001",
                "NH-CVE-2023-48795"
            ]
        );
        let redis = &findings[0];
        assert_eq!(
            (redis.severity, redis.status),
            (Severity::Critical, FindingStatus::Confirmed)
        );
        let cve = &findings[1];
        assert_eq!(
            cve.status,
            FindingStatus::Potential,
            "nunca confirmado solo por versión"
        );
        assert_eq!(cve.cves, ["CVE-2024-6387"]);
        assert!(cve.description.contains("verifíquelo"));
        assert!(
            findings
                .iter()
                .all(|f| !f.evidence.is_empty() && !f.recommendation.is_empty())
        );
    }

    #[test]
    fn identificacion_solo_por_puerto_es_potencial() {
        let hosts = vec![host_with(vec![port(
            23,
            svc("telnet", None, None, None, 30),
        )])];
        let findings = assess(&hosts, &Catalog::default(), now());
        assert_eq!(findings[0].status, FindingStatus::Potential);
    }

    fn tls_info(
        versions: &[(TlsVersion, bool, Option<&str>)],
        cert: Option<CertificateInfo>,
    ) -> TlsInfo {
        TlsInfo {
            versions: versions
                .iter()
                .map(|(version, ok, cipher)| TlsVersionSupport {
                    version: *version,
                    supported: Some(*ok),
                    cipher: cipher.map(Into::into),
                })
                .collect(),
            certificate: cert,
        }
    }

    fn cert(not_after: DateTime<Utc>, self_signed: bool, sig: &str, bits: u32) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=x".into(),
            issuer: if self_signed {
                "CN=x".into()
            } else {
                "CN=CA".into()
            },
            sans: vec![],
            serial: "01".into(),
            not_before: Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap(),
            not_after,
            signature_algorithm: sig.into(),
            key_algorithm: "RSA".into(),
            key_bits: Some(bits),
            self_signed,
        }
    }

    #[test]
    fn reglas_tls() {
        let expired = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let mut p = port(443, svc("https", None, None, None, 75));
        p.tls = Some(tls_info(
            &[
                (TlsVersion::Tls10, true, Some("TLS_RSA_WITH_RC4_128_SHA")),
                (TlsVersion::Tls11, false, None),
                (
                    TlsVersion::Tls12,
                    true,
                    Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
                ),
                (TlsVersion::Tls13, false, None),
            ],
            Some(cert(expired, true, "sha1WithRSAEncryption", 1024)),
        ));
        let findings = assess(&[host_with(vec![p])], &Catalog::default(), now());
        let got = ids(&findings);
        for expected in [
            "NH-TLS-001",
            "NH-TLS-003",
            "NH-TLS-004",
            "NH-TLS-010",
            "NH-TLS-013",
            "NH-TLS-014",
            "NH-TLS-015",
        ] {
            assert!(got.contains(&expected), "falta {expected}: {got:?}");
        }
        assert!(!got.contains(&"NH-TLS-002"), "TLS 1.2 sí está disponible");
    }

    #[test]
    fn tls_moderno_sin_hallazgos_graves() {
        let valid = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 0).unwrap();
        let mut p = port(443, svc("https", None, None, None, 75));
        p.tls = Some(tls_info(
            &[
                (TlsVersion::Tls10, false, None),
                (TlsVersion::Tls11, false, None),
                (
                    TlsVersion::Tls12,
                    true,
                    Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
                ),
                (TlsVersion::Tls13, true, Some("TLS13_AES_256_GCM_SHA384")),
            ],
            Some(cert(valid, false, "sha256WithRSAEncryption", 2048)),
        ));
        assert!(assess(&[host_with(vec![p])], &Catalog::default(), now()).is_empty());
    }

    #[test]
    fn reglas_http_y_componentes() {
        let mut p = port(
            80,
            svc("http", Some("Apache httpd"), Some("2.4.49"), None, 90),
        );
        p.http = Some(HttpInfo {
            tls: false,
            status: 200,
            headers: vec![
                HttpHeader {
                    name: "server".into(),
                    value: "Apache/2.4.49 (Unix) OpenSSL/1.0.1f".into(),
                },
                HttpHeader {
                    name: "x-powered-by".into(),
                    value: "PHP/7.4.3".into(),
                },
                HttpHeader {
                    name: "set-cookie".into(),
                    value: "SESSID=abc; path=/".into(),
                },
            ],
            title: None,
        });
        let comps = rules::components(&p);
        assert!(comps.contains(&("OpenSSL".into(), "1.0.1f".into())));
        assert!(comps.contains(&("PHP".into(), "7.4.3".into())));
        let findings = assess(&[host_with(vec![p])], &Catalog::embedded().unwrap(), now());
        let got = ids(&findings);
        for expected in [
            "NH-CVE-2021-42013",
            "NH-CVE-2021-41773",
            "NH-CVE-2014-0160",
            "NH-EOL-PHP",
            "NH-EOL-OPENSSL",
            "NH-HTTP-002",
            "NH-HTTP-005",
            "NH-HTTP-006",
            "NH-HTTP-007",
        ] {
            assert!(got.contains(&expected), "falta {expected}: {got:?}");
        }
        assert_eq!(
            findings[0].severity,
            Severity::Critical,
            "ordenado por severidad"
        );
    }

    #[test]
    fn reglas_dns() {
        let mut p = port(53, svc("domain", None, None, None, 30));
        p.dns = Some(DnsInfo {
            version_bind: Some("9.11.4".into()),
            recursion_available: true,
            recursive_answer: true,
        });
        let findings = assess(&[host_with(vec![p])], &Catalog::default(), now());
        assert_eq!(ids(&findings), ["NH-DNS-001", "NH-DNS-002"]);
    }
}
