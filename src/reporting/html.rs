//! Informe HTML autocontenido: un único archivo sin JavaScript ni recursos externos,
//! legible en pantalla (tema claro/oscuro) e imprimible.
//!
//! Todo el contenido procedente de la red (banners, cabeceras, títulos, certificados) se
//! escapa con [`escape`].

use std::fmt::Write as _;

use super::summary::{ExecutiveSummary, summarize};
use crate::core::model::{Finding, FindingStatus, Host, ScanReport, Severity};

/// Escapa texto para insertarlo en HTML (contenido o atributos).
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--text:#1c2430;--muted:#5d6878;--line:#dde2e8;--accent:#1f5fbf;
--crit:#8e1b1b;--high:#c2410c;--med:#b7791f;--low:#2f6f9f;--info:#6b7280;}
@media (prefers-color-scheme:dark){:root{--bg:#11151b;--card:#1a2029;--text:#e4e8ee;--muted:#9aa5b4;
--line:#2c3440;--accent:#6ea8ff;--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#7cc4fa;--info:#9ca3af;}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 16px 60px}
header{border-bottom:3px solid var(--accent);padding-bottom:14px;margin-bottom:22px}
h1{margin:0;font-size:26px}h2{font-size:20px;margin:34px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:16px;margin:0 0 6px}.muted{color:var(--muted)}code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .n{font-size:28px;font-weight:700}.card .l{color:var(--muted);font-size:13px}
.verdict{background:var(--card);border-left:5px solid var(--accent);padding:12px 16px;border-radius:6px;margin:14px 0}
.sev{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.sev.crit{background:var(--crit)}.sev.high{background:var(--high)}.sev.med{background:var(--med)}
.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.status{font-size:12px;border:1px solid var(--line);border-radius:999px;padding:0 8px;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.table-wrap{overflow-x:auto}
.finding{background:var(--card);border:1px solid var(--line);border-left-width:5px;border-radius:8px;padding:14px 16px;margin:12px 0}
.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.med{border-left-color:var(--med)}
.finding.low{border-left-color:var(--low)}.finding.info{border-left-color:var(--info)}
.finding ul{margin:6px 0 6px 18px;padding:0}.rec{margin-top:8px}
.bar{height:10px;border-radius:5px;background:var(--line);overflow:hidden;margin-top:8px}.bar>span{display:block;height:100%;background:var(--accent)}
footer{margin-top:40px;color:var(--muted);font-size:13px}
@media print{body{background:#fff;color:#000}.finding,.card,table{break-inside:avoid}main{max-width:none}}
"#;

/// Genera el informe HTML completo.
#[must_use]
pub fn render(report: &ScanReport, audit_id: Option<i64>) -> String {
    let summary = summarize(report);
    let mut html = String::with_capacity(32 * 1024);
    let title = match audit_id {
        Some(id) => format!("Informe de auditoría #{id}"),
        None => "Informe de auditoría".to_owned(),
    };
    let _ = write!(
        html,
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>NetHunter · {}</title><style>{CSS}</style></head><body><main>",
        escape(&title)
    );
    write_header(&mut html, report, &title);
    write_summary(&mut html, report, &summary);
    write_hosts(&mut html, report);
    write_findings(&mut html, &report.findings);
    write_services(&mut html, &report.hosts);
    write_warnings(&mut html, report);
    let _ = write!(
        html,
        "<footer>Generado por NetHunter {} · Los hallazgos <b>potenciales</b> se basan en indicios \
         (p. ej. la versión anunciada) y deben verificarse manualmente antes de actuar. \
         Use esta información solo dentro del alcance autorizado.</footer></main></body></html>",
        escape(&report.tool_version)
    );
    html
}

fn write_header(html: &mut String, report: &ScanReport, title: &str) {
    let targets = if report.targets.is_empty() {
        "—".to_owned()
    } else {
        report.targets.join(", ")
    };
    let stages: Vec<&str> = report.stages.iter().map(|s| s.label()).collect();
    let _ = write!(
        html,
        "<header><h1>{}</h1><div class=\"muted\">Objetivos: <span class=\"mono\">{}</span> · \
         {} · duración {:.1} s · comando <code>{}</code>{}</div>\
         <div class=\"muted\">Etapas: {}</div></header>",
        escape(title),
        escape(&targets),
        report.started_at.format("%Y-%m-%d %H:%M UTC"),
        report.duration_secs(),
        escape(&report.command),
        if report.interrupted {
            " · <b>INTERRUMPIDA (resultados parciales)</b>"
        } else {
            ""
        },
        escape(&stages.join(", "))
    );
}

fn write_summary(html: &mut String, report: &ScanReport, summary: &ExecutiveSummary) {
    html.push_str("<h2>Resumen ejecutivo</h2>");
    let _ = write!(
        html,
        "<div class=\"verdict\"><b>{}</b><div class=\"bar\"><span style=\"width:{}%\"></span></div>\
         <div class=\"muted\">Puntuación de riesgo {}/100 · nivel {}</div></div>",
        escape(&summary.verdict),
        summary.risk.score,
        summary.risk.score,
        summary.risk.level.label()
    );
    html.push_str("<div class=\"cards\">");
    let card = |html: &mut String, n: usize, label: &str| {
        let _ = write!(
            html,
            "<div class=\"card\"><div class=\"n\">{n}</div><div class=\"l\">{}</div></div>",
            escape(label)
        );
    };
    card(
        html,
        summary.hosts_up,
        &format!("hosts activos de {}", summary.hosts_probed),
    );
    card(html, summary.open_ports, "puertos abiertos");
    card(
        html,
        report.findings.len(),
        &format!(
            "hallazgos ({} confirmados, {} potenciales)",
            summary.confirmed, summary.potential
        ),
    );
    for (severity, count) in &summary.by_severity {
        if *count > 0 && *severity >= Severity::Medium {
            card(
                html,
                *count,
                &format!("hallazgos de severidad {}", severity.label().to_lowercase()),
            );
        }
    }
    html.push_str("</div>");
    if !summary.priorities.is_empty() {
        html.push_str("<h3 style=\"margin-top:16px\">Prioridades</h3><ol>");
        for item in &summary.priorities {
            let _ = write!(html, "<li>{}</li>", escape(item));
        }
        html.push_str("</ol>");
    }
}

fn write_hosts(html: &mut String, report: &ScanReport) {
    if report.hosts.is_empty() {
        return;
    }
    let risks = crate::security::risk::by_host(&report.findings);
    html.push_str(
        "<h2>Dispositivos</h2><div class=\"table-wrap\"><table><tr><th>IP</th><th>MAC</th>\
         <th>Fabricante</th><th>Puertos abiertos</th><th>Riesgo</th><th>Notas</th></tr>",
    );
    for host in &report.hosts {
        let risk = risks.iter().find(|(ip, _)| *ip == host.ip).map(|(_, r)| *r);
        let ports: Vec<String> = host.ports.iter().map(|p| p.port.to_string()).collect();
        let mut notes = Vec::new();
        if host.is_gateway {
            notes.push("gateway".to_owned());
        }
        if let Some(reason) = host.up_reason {
            notes.push(reason.to_string());
        }
        let _ = write!(
            html,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
            host.ip,
            host.mac.map_or_else(|| "—".to_owned(), |m| m.to_string()),
            escape(host.vendor.as_deref().unwrap_or("—")),
            escape(&if ports.is_empty() {
                "—".to_owned()
            } else {
                ports.join(", ")
            }),
            risk.map_or_else(
                || "—".to_owned(),
                |r| format!(
                    "<span class=\"sev {}\">{}</span> {}/100",
                    severity_class(r.level),
                    r.level.label(),
                    r.score
                )
            ),
            escape(&notes.join(" · "))
        );
    }
    html.push_str("</table></div>");
}

fn write_findings(html: &mut String, findings: &[Finding]) {
    if findings.is_empty() {
        return;
    }
    html.push_str("<h2>Hallazgos técnicos</h2>");
    for finding in findings {
        let class = severity_class(finding.severity);
        let target = finding.port.map_or_else(
            || finding.host.to_string(),
            |p| format!("{}:{p}", finding.host),
        );
        let _ = write!(
            html,
            "<div class=\"finding {class}\"><h3><span class=\"sev {class}\">{}</span> {} \
             <span class=\"status\">{}</span></h3><div class=\"muted mono\">{} · {}</div><p>{}</p>",
            finding.severity.label(),
            escape(&finding.title),
            status_label(finding.status),
            escape(&finding.id),
            escape(&target),
            escape(&finding.description)
        );
        if !finding.cves.is_empty() {
            let _ = write!(
                html,
                "<div><b>CVE:</b> <span class=\"mono\">{}</span></div>",
                escape(&finding.cves.join(", "))
            );
        }
        if !finding.evidence.is_empty() {
            html.push_str("<b>Evidencias</b><ul>");
            for ev in &finding.evidence {
                let _ = write!(
                    html,
                    "<li><span class=\"muted\">{}:</span> <span class=\"mono\">{}</span></li>",
                    escape(&ev.source),
                    escape(&ev.detail)
                );
            }
            html.push_str("</ul>");
        }
        let _ = write!(
            html,
            "<div class=\"rec\"><b>Recomendación:</b> {}</div></div>",
            escape(&finding.recommendation)
        );
    }
}

const fn status_label(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Confirmed => "confirmado",
        FindingStatus::Potential => "potencial · verificar",
        FindingStatus::Informational => "informativo",
    }
}

fn write_services(html: &mut String, hosts: &[Host]) {
    let rows: Vec<String> = hosts
        .iter()
        .flat_map(|host| {
            host.ports.iter().map(move |port| {
                let (name, product, banner, confidence) = port.service.as_ref().map_or(
                    ("?".to_owned(), String::new(), String::new(), String::new()),
                    |s| {
                        let product = if s.product.is_some() { s.display_name() } else { String::new() };
                        (
                            if s.tls { format!("{} (TLS)", s.name) } else { s.name.clone() },
                            product,
                            s.banner.clone().unwrap_or_default(),
                            format!("{}%", s.confidence.value()),
                        )
                    },
                );
                let tls = port.tls.as_ref().map(|t| {
                    let versions: Vec<String> = t.supported().map(|v| v.version.to_string()).collect();
                    let cert = t.certificate.as_ref().map_or(String::new(), |c| {
                        format!(" · cert. «{}» hasta {}", c.subject, c.not_after.format("%Y-%m-%d"))
                    });
                    format!("{}{cert}", versions.join(", "))
                });
                format!(
                    "<tr><td class=\"mono\">{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                    host.ip,
                    port.port,
                    escape(&name),
                    escape(&product),
                    escape(&confidence),
                    escape(&tls.unwrap_or_default()),
                    escape(&banner)
                )
            })
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    html.push_str(
        "<h2>Servicios</h2><div class=\"table-wrap\"><table><tr><th>Destino</th><th>Servicio</th>\
         <th>Producto</th><th>Confianza</th><th>TLS</th><th>Respuesta</th></tr>",
    );
    for row in rows {
        html.push_str(&row);
    }
    html.push_str("</table></div>");
}

fn write_warnings(html: &mut String, report: &ScanReport) {
    if report.warnings.is_empty() {
        return;
    }
    html.push_str("<h2>Limitaciones de esta ejecución</h2><ul>");
    for warning in &report.warnings {
        let _ = write!(html, "<li>{}</li>", escape(warning));
    }
    html.push_str("</ul>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::Stage;
    use crate::core::model::*;
    use chrono::Utc;
    use std::net::Ipv4Addr;

    #[test]
    fn escapa_todo() {
        assert_eq!(
            escape("<script>alert('x')</script> & \"y\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;y&quot;"
        );
    }

    #[test]
    fn informe_completo_y_sin_inyeccion() {
        let mut host = Host::new(Ipv4Addr::new(10, 0, 0, 1), HostStatus::Up);
        let mut port = PortResult::open(80, None);
        port.service = Some(Service {
            name: "http".into(),
            product: Some("<img src=x onerror=alert(1)>".into()),
            version: None,
            banner: Some("<script>robo()</script>".into()),
            tls: false,
            confidence: Confidence::saturating(80),
        });
        host.ports.push(port);
        let report = ScanReport {
            schema_version: 1,
            tool_version: "0.1.0".into(),
            command: "audit".into(),
            targets: vec!["10.0.0.0/24".into()],
            started_at: Utc::now(),
            finished_at: Utc::now(),
            interrupted: false,
            stages: vec![Stage::Discovery, Stage::SecurityAssessment],
            network: NetworkContext::default(),
            hosts_probed: 254,
            ports_per_host: 100,
            hosts: vec![host],
            findings: vec![Finding {
                id: "NH-SVC-001".into(),
                title: "Telnet <expuesto>".into(),
                description: "d".into(),
                severity: Severity::High,
                status: FindingStatus::Confirmed,
                host: Ipv4Addr::new(10, 0, 0, 1),
                port: Some(23),
                evidence: vec![Evidence {
                    source: "servicio".into(),
                    detail: "\"><svg onload=x>".into(),
                }],
                cves: vec![],
                recommendation: "Use SSH".into(),
            }],
            warnings: vec!["aviso".into()],
        };
        let html = render(&report, Some(7));
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("Informe de auditoría #7"));
        assert!(html.contains("Resumen ejecutivo") && html.contains("Hallazgos técnicos"));
        assert!(html.contains("Telnet &lt;expuesto&gt;"));
        assert!(!html.contains("<script>robo()"), "banner sin escapar");
        assert!(!html.contains("<img src=x"), "producto sin escapar");
        assert!(!html.contains("\"><svg onload=x>"), "evidencia sin escapar");
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "sin recursos externos"
        );
    }
}
