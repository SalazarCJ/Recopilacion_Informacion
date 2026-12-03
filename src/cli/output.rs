//! Presentación de resultados en texto o JSON (stdout). Sin lógica de negocio.

use std::io::{self, Write};
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::core::engine::ScanPlan;
use crate::core::engine::Stage;
use crate::core::error::Result;
use crate::core::model::{Host, HostStatus, NetworkContext, ScanReport, Severity};
use crate::reporting::diff::AuditDiff;
use crate::storage::{AuditSummary, Operation};

/// Escribe el plan validado.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_plan(plan: &ScanPlan, json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, plan);
    }
    write_plan_text(&mut out, plan)?;
    Ok(())
}

/// Escribe el informe de una operación.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_report(report: &ScanReport, json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, report);
    }
    write_report_text(&mut out, report)?;
    Ok(())
}

/// Escribe las interfaces locales y el gateway.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_interfaces(context: &NetworkContext, json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, context);
    }
    write_interfaces_text(&mut out, context)?;
    Ok(())
}

fn write_report_text(out: &mut impl Write, report: &ScanReport) -> io::Result<()> {
    let state = if report.interrupted {
        "INTERRUMPIDO"
    } else {
        "completado"
    };
    writeln!(
        out,
        "{} {state}: {} hosts activos de {} sondeados · {} puertos abiertos · {:.1} s",
        command_title(&report.command),
        report.hosts_up().count(),
        report.hosts_probed,
        report.open_port_count(),
        report.duration_secs()
    )?;
    if let Some(gw) = &report.network.gateway {
        writeln!(out, "Gateway por defecto: {} ({})", gw.ip, gw.interface)?;
    }
    if report.hosts.is_empty() {
        return Ok(());
    }
    writeln!(out)?;
    writeln!(
        out,
        "{:<16} {:<18} {:<34} Evidencia",
        "IP", "MAC", "Fabricante"
    )?;
    for host in &report.hosts {
        writeln!(
            out,
            "{:<16} {:<18} {:<34} {}",
            host.ip.to_string(),
            host.mac
                .map_or_else(|| "-".to_owned(), |mac| mac.to_string()),
            truncate(host.vendor.as_deref().unwrap_or("-"), 34),
            evidence(host, &report.network)
        )?;
    }
    write_ports_text(out, report)?;
    write_findings_text(out, report)
}

fn write_ports_text(out: &mut impl Write, report: &ScanReport) -> io::Result<()> {
    let scanned: Vec<&Host> = report
        .hosts
        .iter()
        .filter(|h| h.port_summary.is_some())
        .collect();
    if scanned.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nPuertos")?;
    for host in scanned {
        let Some(summary) = host.port_summary else {
            continue;
        };
        writeln!(
            out,
            "  {}  {} escaneados: {} abiertos, {} cerrados, {} filtrados",
            host.ip, summary.scanned, summary.open, summary.closed, summary.filtered
        )?;
        for port in &host.ports {
            let (name, detail, confidence) = port.service.as_ref().map_or_else(
                || ("?".to_owned(), String::new(), String::new()),
                |svc| {
                    let detail = match (&svc.product, &svc.version) {
                        (Some(_), _) => svc.display_name(),
                        _ => String::new(),
                    };
                    let name = if svc.tls && !svc.name.ends_with('s') && svc.name != "ssl" {
                        format!("{}/tls", svc.name)
                    } else {
                        svc.name.clone()
                    };
                    (name, detail, format!("[{}%]", svc.confidence.value()))
                },
            );
            writeln!(
                out,
                "    {:<10} {:<16} {:<36} {confidence}",
                format!("{}/tcp", port.port),
                truncate(&name, 16),
                truncate(&detail, 36)
            )?;
        }
    }
    Ok(())
}

fn write_findings_text(out: &mut impl Write, report: &ScanReport) -> io::Result<()> {
    if !report.stages.contains(&Stage::SecurityAssessment) {
        return Ok(());
    }
    let counts: Vec<String> = Severity::DESCENDING
        .iter()
        .map(|&sev| {
            format!(
                "{} {}",
                report.count_severity(sev),
                sev.label().to_lowercase()
            )
        })
        .collect();
    writeln!(out, "\nHallazgos: {}", counts.join(" · "))?;
    for finding in &report.findings {
        let target = finding.port.map_or_else(
            || finding.host.to_string(),
            |port| format!("{}:{port}", finding.host),
        );
        writeln!(
            out,
            "  [{:<11}] {:<10} {:<21} {} ({})",
            finding.severity.label(),
            finding.id,
            target,
            finding.title,
            finding.status.label()
        )?;
        if !finding.cves.is_empty() {
            writeln!(out, "                CVE: {}", finding.cves.join(", "))?;
        }
    }
    Ok(())
}

fn command_title(command: &str) -> &'static str {
    match command {
        "scan" => "Descubrimiento",
        "ports" => "Escaneo de puertos",
        "services" => "Detección de servicios",
        "audit" => "Auditoría",
        _ => "Operación",
    }
}

fn evidence(host: &Host, network: &NetworkContext) -> String {
    let mut parts = Vec::new();
    match (
        network.interface_with_ip(host.ip),
        host.status,
        host.up_reason,
    ) {
        (Some(iface), _, _) => parts.push(format!("este equipo ({})", iface.name)),
        (None, _, Some(reason)) => parts.push(reason.to_string()),
        (None, HostStatus::Unknown, None) => {
            parts.push("indeterminado (errores locales)".to_owned());
        }
        _ => {}
    }
    if host.is_gateway {
        parts.push("gateway".to_owned());
    }
    parts.join(" · ")
}

fn write_interfaces_text(out: &mut impl Write, context: &NetworkContext) -> io::Result<()> {
    writeln!(
        out,
        "{:<18} {:<18} {:<20} {:<18} Estado",
        "Interfaz", "IPv4", "Red", "MAC"
    )?;
    for iface in &context.interfaces {
        let state = match (iface.is_up, iface.is_loopback) {
            (_, true) => "loopback",
            (true, false) => "activa",
            (false, false) => "inactiva",
        };
        writeln!(
            out,
            "{:<18} {:<18} {:<20} {:<18} {state}",
            truncate(&iface.name, 18),
            iface.ip.to_string(),
            iface.network.to_string(),
            iface
                .mac
                .map_or_else(|| "-".to_owned(), |mac| mac.to_string()),
        )?;
    }
    match &context.gateway {
        Some(gw) => {
            writeln!(out, "\nGateway por defecto: {} ({})", gw.ip, gw.interface)?;
            let lan = context
                .interfaces
                .iter()
                .find(|iface| iface.name == gw.interface && iface.network.contains(&gw.ip));
            if let Some(lan) = lan {
                writeln!(out, "Sugerencia: nethunter scan --target {}", lan.network)?;
            }
        }
        None => writeln!(out, "\nGateway por defecto: no determinado")?,
    }
    Ok(())
}

/// Recorta a `max` caracteres (no bytes) añadiendo «…».
fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// Lista el historial de auditorías.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_history(audits: &[AuditSummary], json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, &audits);
    }
    if audits.is_empty() {
        writeln!(out, "El historial está vacío.")?;
        return Ok(());
    }
    writeln!(
        out,
        "{:>5}  {:<17} {:<12} {:<24} {:>6} {:>7} {:>9}  Riesgo",
        "ID", "Fecha (UTC)", "Comando", "Objetivos", "Hosts", "Puertos", "Hallazgos"
    )?;
    for audit in audits {
        writeln!(
            out,
            "{:>5}  {:<17} {:<12} {:<24} {:>6} {:>7} {:>9}  {}/100 {}{}",
            format!("#{}", audit.id),
            audit.started_at.format("%Y-%m-%d %H:%M"),
            audit.command,
            truncate(&audit.targets, 24),
            audit.hosts_up,
            audit.open_ports,
            audit.findings,
            audit.risk_score,
            audit.risk_level,
            if audit.interrupted {
                " (interrumpida)"
            } else {
                ""
            }
        )?;
    }
    Ok(())
}

/// Lista el registro de operaciones.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_operations(operations: &[Operation], json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, &operations);
    }
    for op in operations {
        writeln!(
            out,
            "{}  {:<9} {:<24} {}{}{}",
            op.at.format("%Y-%m-%d %H:%M:%S"),
            op.command,
            truncate(&op.targets, 24),
            op.outcome,
            if op.dry_run { " (simulación)" } else { "" },
            op.audit_id
                .map_or_else(String::new, |id| format!(" → #{id}"))
        )?;
    }
    Ok(())
}

/// Muestra la comparación entre dos auditorías.
///
/// # Errors
///
/// Error de E/S al escribir en stdout.
pub fn print_diff(diff: &AuditDiff, old: i64, new: i64, json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return write_json(&mut out, diff);
    }
    writeln!(out, "Cambios de la auditoría #{old} a la #{new}")?;
    if diff.is_empty() {
        writeln!(out, "  Sin cambios.")?;
        return Ok(());
    }
    for ip in &diff.hosts_added {
        writeln!(out, "  + host {ip}")?;
    }
    for ip in &diff.hosts_removed {
        writeln!(out, "  - host {ip}")?;
    }
    for (ip, port) in &diff.ports_opened {
        writeln!(out, "  + puerto {ip}:{port}")?;
    }
    for (ip, port) in &diff.ports_closed {
        writeln!(out, "  - puerto {ip}:{port}")?;
    }
    for change in &diff.services_changed {
        writeln!(
            out,
            "  ~ {}:{} {} → {}",
            change.host, change.port, change.before, change.after
        )?;
    }
    for f in &diff.findings_new {
        writeln!(
            out,
            "  + [{}] {} {} ({})",
            f.severity.label(),
            f.id,
            f.title,
            f.host
        )?;
    }
    for f in &diff.findings_resolved {
        writeln!(
            out,
            "  - [{}] {} {} ({}) resuelto",
            f.severity.label(),
            f.id,
            f.title,
            f.host
        )?;
    }
    Ok(())
}

fn write_json<T: Serialize>(out: &mut impl Write, value: &T) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, value).map_err(io::Error::from)?;
    writeln!(out)?;
    Ok(())
}

fn write_plan_text(out: &mut impl Write, plan: &ScanPlan) -> io::Result<()> {
    let stages: Vec<&str> = plan.stages.iter().map(|s| s.label()).collect();
    let targets: Vec<String> = plan.targets.iter().map(ToString::to_string).collect();

    writeln!(
        out,
        "Plan de escaneo (simulación: no se ha enviado tráfico)"
    )?;
    writeln!(out, "  Alcance      {}", plan.scope)?;
    writeln!(out, "  Etapas       {}", stages.join(", "))?;
    writeln!(out, "  Objetivos    {}", targets.join(", "))?;
    if !plan.excludes.is_empty() {
        let excludes: Vec<String> = plan.excludes.iter().map(ToString::to_string).collect();
        writeln!(out, "  Excluidos    {}", excludes.join(", "))?;
    }
    writeln!(out, "  Hosts        {}", describe_hosts(&plan.hosts))?;
    if let Some(ports) = &plan.ports {
        writeln!(out, "  Puertos      {} ({})", ports.len(), ports.source())?;
        writeln!(
            out,
            "  Conexiones   {} previstas",
            plan.estimated_connections
        )?;
    }
    writeln!(
        out,
        "  Límites      concurrencia {} · timeout {} ms · {} conexiones/s · máx. {} hosts",
        plan.config.concurrency(),
        plan.config.timeout().as_millis(),
        plan.config.rate_per_sec(),
        plan.config.max_hosts()
    )?;
    if plan.ports.is_some() {
        writeln!(
            out,
            "  Duración     ≥ {} s (según el límite de velocidad)",
            plan.estimated_min_duration_secs
        )?;
    }
    Ok(())
}

fn describe_hosts(hosts: &[Ipv4Addr]) -> String {
    match hosts {
        [] => "0".to_owned(),
        [only] => format!("1 ({only})"),
        [first, .., last] => format!("{} ({first} … {last})", hosts.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respeta_caracteres() {
        assert_eq!(truncate("corto", 10), "corto");
        assert_eq!(truncate("Compañía Ñandú", 6), "Compa…");
        assert_eq!(truncate("abc", 3), "abc");
    }

    #[test]
    fn describe_hosts_resume_la_lista() {
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let b = Ipv4Addr::new(10, 0, 0, 9);
        assert_eq!(describe_hosts(&[]), "0");
        assert_eq!(describe_hosts(&[a]), "1 (10.0.0.1)");
        assert_eq!(describe_hosts(&[a, a, b]), "3 (10.0.0.1 … 10.0.0.9)");
    }
}
