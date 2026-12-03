//! Dibujo de la TUI. Funciones puras sobre [`App`]: sin E/S.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Gauge, Paragraph, Row, Table, TableState, Tabs, Wrap};

use super::app::{App, Field, Mode, View};
use crate::core::model::{FindingStatus, Severity};
use crate::core::progress::ProgressSnapshot;
use crate::reporting::summary::summarize;

const ACCENT: Color = Color::Cyan;

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => Color::LightRed,
        Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
        Severity::Info => Color::Gray,
    }
}

/// Dibuja la pantalla completa.
pub fn draw(frame: &mut Frame<'_>, app: &App, progress: Option<ProgressSnapshot>) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(if progress.is_some() { 4 } else { 2 }),
    ])
    .areas(frame.area());

    draw_tabs(frame, app, header);
    match app.view {
        View::Dashboard => draw_dashboard(frame, app, body),
        View::Devices => draw_devices(frame, app, body),
        View::Ports => draw_ports(frame, app, body),
        View::Services => draw_services(frame, app, body),
        View::Risks => draw_risks(frame, app, body),
        View::History => draw_history(frame, app, body),
        View::Settings => draw_settings(frame, app, body),
    }
    draw_footer(frame, app, progress, footer);
}

fn draw_tabs(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let titles: Vec<String> = View::ALL
        .iter()
        .enumerate()
        .map(|(i, v)| format!("{} {}", i + 1, v.title()))
        .collect();
    let selected = View::ALL.iter().position(|v| *v == app.view).unwrap_or(0);
    let tabs = Tabs::new(titles)
        .select(selected)
        .highlight_style(
            Style::new()
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        )
        .block(Block::bordered().title(" NetHunter · Network Intelligence Scanner ".bold()));
    frame.render_widget(tabs, area);
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, progress: Option<ProgressSnapshot>, area: Rect) {
    let mut status_area = area;
    if let Some(snap) = progress {
        let [gauge_area, rest] =
            Layout::vertical([Constraint::Length(3), Constraint::Min(1)]).areas(area);
        let stage = snap.stage.map_or("preparando", |s| s.label());
        let gauge = Gauge::default()
            .block(Block::bordered().title(" Progreso · c cancela "))
            .gauge_style(Style::new().fg(ACCENT))
            .percent(u16::from(snap.percent()))
            .label(format!(
                "{stage}: {}/{} ({}%) · {} encontrados",
                snap.done,
                snap.total,
                snap.percent(),
                snap.found
            ));
        frame.render_widget(gauge, gauge_area);
        status_area = rest;
    }
    let help = match app.mode {
        Mode::Normal => {
            "Tab/1-7 vistas · ↑↓ mover · e objetivo · p perfil · s iniciar · c cancelar · q salir"
        }
        Mode::EditTarget | Mode::EditField(_) => "Enter confirma · Esc cancela",
    };
    let lines = vec![Line::from(app.status.clone()), Line::from(help.dark_gray())];
    frame.render_widget(Paragraph::new(lines), status_area);
}

fn draw_dashboard(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let [target_area, cards_area, detail_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(5),
        Constraint::Min(3),
    ])
    .areas(area);

    let (target_text, style) = if app.mode == Mode::EditTarget {
        (format!("{}▏", app.input), Style::new().fg(Color::Yellow))
    } else if app.target.is_empty() {
        (
            "(pulse «e» para escribir IP, CIDR o rango)".to_owned(),
            Style::new().fg(Color::DarkGray),
        )
    } else {
        (app.target.clone(), Style::new())
    };
    let title = format!(
        " Objetivo · perfil «{}» (p cambia) ",
        app.settings.profile_name()
    );
    frame.render_widget(
        Paragraph::new(target_text)
            .style(style)
            .block(Block::bordered().title(title)),
        target_area,
    );

    let Some(report) = &app.report else {
        let text = if app.scanning {
            "Operación en curso…"
        } else {
            "Aún no hay resultados. Inicie una operación o cargue una auditoría del historial (6)."
        };
        frame.render_widget(Paragraph::new(text).block(Block::bordered()), cards_area);
        return;
    };
    let summary = summarize(report);
    let cards = Layout::horizontal([Constraint::Ratio(1, 4); 4]).split(cards_area);
    let card = |label: &str, value: String, color: Color| {
        Paragraph::new(vec![
            Line::from(value.bold().fg(color)),
            Line::from(label.to_owned().dark_gray()),
        ])
        .block(Block::bordered())
        .centered()
    };
    frame.render_widget(
        card(
            "hosts activos",
            format!("{} / {}", summary.hosts_up, summary.hosts_probed),
            ACCENT,
        ),
        cards[0],
    );
    frame.render_widget(
        card("puertos abiertos", summary.open_ports.to_string(), ACCENT),
        cards[1],
    );
    frame.render_widget(
        card(
            &format!("hallazgos ({} confirmados)", summary.confirmed),
            report.findings.len().to_string(),
            severity_color(summary.risk.level),
        ),
        cards[2],
    );
    frame.render_widget(
        card(
            &format!("riesgo {}", summary.risk.level.label().to_lowercase()),
            format!("{}/100", summary.risk.score),
            severity_color(summary.risk.level),
        ),
        cards[3],
    );

    let mut lines = vec![Line::from(summary.verdict.clone().bold()), Line::from("")];
    let counts: Vec<Span<'_>> = summary
        .by_severity
        .iter()
        .flat_map(|(sev, n)| {
            [
                Span::styled(
                    format!("{} {}", n, sev.label().to_lowercase()),
                    Style::new().fg(severity_color(*sev)),
                ),
                Span::raw("   "),
            ]
        })
        .collect();
    lines.push(Line::from(counts));
    if !summary.priorities.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from("Prioridades".bold()));
        lines.extend(
            summary
                .priorities
                .iter()
                .map(|p| Line::from(format!("  • {p}"))),
        );
    }
    let id = app
        .report_id
        .map_or_else(String::new, |id| format!(" #{id}"));
    let title = format!(
        " Resumen{id} · {} · {} · {:.1} s{} ",
        report.command,
        report.targets.join(", "),
        report.duration_secs(),
        if report.interrupted {
            " · INTERRUMPIDA"
        } else {
            ""
        }
    );
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(title)),
        detail_area,
    );
}

fn table<'a>(
    app: &App,
    header: &[&'a str],
    rows: Vec<Row<'a>>,
    widths: &[Constraint],
    title: &str,
    area: Rect,
    frame: &mut Frame<'_>,
) {
    let empty = rows.is_empty();
    let table = Table::new(rows, widths.to_vec())
        .header(
            Row::new(header.iter().map(|h| Cell::from(*h))).style(Style::new().bold().fg(ACCENT)),
        )
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .block(Block::bordered().title(format!(" {title} ")));
    let mut state = TableState::default().with_selected((!empty).then_some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_devices(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let rows = app
        .report
        .iter()
        .flat_map(|r| &r.hosts)
        .map(|host| {
            let mut notes = Vec::new();
            if host.is_gateway {
                notes.push("gateway".to_owned());
            }
            if let Some(reason) = host.up_reason {
                notes.push(reason.to_string());
            }
            Row::new(vec![
                host.ip.to_string(),
                host.mac.map_or_else(|| "-".into(), |m| m.to_string()),
                host.vendor.clone().unwrap_or_else(|| "-".into()),
                host.ports.len().to_string(),
                notes.join(" · "),
            ])
        })
        .collect();
    table(
        app,
        &["IP", "MAC", "Fabricante", "Abiertos", "Evidencia"],
        rows,
        &[
            Constraint::Length(16),
            Constraint::Length(18),
            Constraint::Percentage(35),
            Constraint::Length(9),
            Constraint::Min(10),
        ],
        "Dispositivos",
        area,
        frame,
    );
}

fn draw_ports(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let rows = app
        .report
        .iter()
        .flat_map(|r| &r.hosts)
        .flat_map(|host| {
            host.ports.iter().map(move |port| {
                Row::new(vec![
                    host.ip.to_string(),
                    format!("{}/tcp", port.port),
                    "abierto".to_owned(),
                    port.service
                        .as_ref()
                        .map_or_else(|| "?".into(), |s| s.name.clone()),
                    port.latency_ms
                        .map_or_else(|| "-".into(), |ms| format!("{ms} ms")),
                ])
            })
        })
        .collect();
    table(
        app,
        &["Host", "Puerto", "Estado", "Servicio", "Latencia"],
        rows,
        &[
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Percentage(40),
            Constraint::Min(8),
        ],
        "Puertos abiertos",
        area,
        frame,
    );
}

fn draw_services(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let rows = app
        .report
        .iter()
        .flat_map(|r| &r.hosts)
        .flat_map(|host| {
            host.ports.iter().map(move |port| {
                let (name, product, confidence, banner) = port.service.as_ref().map_or_else(
                    || ("?".to_owned(), String::new(), String::new(), String::new()),
                    |s| {
                        (
                            if s.tls {
                                format!("{} (TLS)", s.name)
                            } else {
                                s.name.clone()
                            },
                            if s.product.is_some() {
                                s.display_name()
                            } else {
                                String::new()
                            },
                            format!("{}%", s.confidence.value()),
                            s.banner.clone().unwrap_or_default(),
                        )
                    },
                );
                let tls = port.tls.as_ref().map_or_else(String::new, |t| {
                    t.supported()
                        .map(|v| v.version.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                });
                Row::new(vec![
                    format!("{}:{}", host.ip, port.port),
                    name,
                    product,
                    confidence,
                    tls,
                    banner,
                ])
            })
        })
        .collect();
    table(
        app,
        &[
            "Destino",
            "Servicio",
            "Producto",
            "Conf.",
            "TLS",
            "Respuesta",
        ],
        rows,
        &[
            Constraint::Length(22),
            Constraint::Length(16),
            Constraint::Length(24),
            Constraint::Length(6),
            Constraint::Length(18),
            Constraint::Min(10),
        ],
        "Servicios",
        area,
        frame,
    );
}

fn draw_risks(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let [list_area, detail_area] =
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(area);
    let findings = app.findings();
    let rows = findings
        .iter()
        .map(|f| {
            let target = f
                .port
                .map_or_else(|| f.host.to_string(), |p| format!("{}:{p}", f.host));
            Row::new(vec![
                Cell::from(f.severity.label()).style(Style::new().fg(severity_color(f.severity))),
                Cell::from(f.id.clone()),
                Cell::from(target),
                Cell::from(f.title.clone()),
                Cell::from(f.status.label()),
            ])
        })
        .collect();
    table(
        app,
        &["Severidad", "Regla", "Destino", "Hallazgo", "Estado"],
        rows,
        &[
            Constraint::Length(12),
            Constraint::Length(20),
            Constraint::Length(22),
            Constraint::Min(20),
            Constraint::Length(12),
        ],
        "Riesgos",
        list_area,
        frame,
    );

    let detail = findings.get(app.selected).map_or_else(
        || {
            vec![Line::from(
                "Sin hallazgos. Ejecute el perfil «audit» para evaluar la seguridad.",
            )]
        },
        |f| {
            let mut lines = vec![
                Line::from(f.title.clone().bold().fg(severity_color(f.severity))),
                Line::from(f.description.clone()),
            ];
            if f.status == FindingStatus::Potential {
                lines.push(Line::from(
                    "Potencial: verifique manualmente antes de actuar.".yellow(),
                ));
            }
            if !f.cves.is_empty() {
                lines.push(Line::from(format!("CVE: {}", f.cves.join(", "))));
            }
            lines.extend(
                f.evidence
                    .iter()
                    .map(|e| Line::from(format!("  · {}: {}", e.source, e.detail))),
            );
            lines.push(Line::from(vec![
                "Recomendación: ".bold(),
                Span::raw(f.recommendation.clone()),
            ]));
            lines
        },
    );
    frame.render_widget(
        Paragraph::new(detail)
            .wrap(Wrap { trim: true })
            .block(Block::bordered().title(" Detalle ")),
        detail_area,
    );
}

fn draw_history(frame: &mut Frame<'_>, app: &App, area: Rect) {
    if !app.has_store {
        frame.render_widget(
            Paragraph::new("Historial no disponible (revise --db).")
                .block(Block::bordered().title(" Historial ")),
            area,
        );
        return;
    }
    let rows = app
        .history
        .iter()
        .map(|a| {
            Row::new(vec![
                format!("#{}", a.id),
                a.started_at.format("%Y-%m-%d %H:%M").to_string(),
                a.command.clone(),
                a.targets.clone(),
                a.hosts_up.to_string(),
                a.findings.to_string(),
                format!("{}/100 {}", a.risk_score, a.risk_level),
            ])
        })
        .collect();
    table(
        app,
        &[
            "ID",
            "Fecha (UTC)",
            "Comando",
            "Objetivos",
            "Hosts",
            "Hallazgos",
            "Riesgo",
        ],
        rows,
        &[
            Constraint::Length(6),
            Constraint::Length(17),
            Constraint::Length(9),
            Constraint::Min(16),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(14),
        ],
        "Historial · Enter carga · r recarga",
        area,
        frame,
    );
}

fn draw_settings(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let rows = Field::ALL
        .iter()
        .map(|&field| {
            let value = match app.mode {
                Mode::EditField(editing) if editing == field => format!("{}▏", app.input),
                _ => app.settings.value(field),
            };
            Row::new(vec![field.label().to_owned(), value])
        })
        .collect();
    table(
        app,
        &["Parámetro", "Valor"],
        rows,
        &[Constraint::Length(28), Constraint::Min(10)],
        "Configuración · Enter edita (perfil: alterna) · límites validados como en la CLI",
        area,
        frame,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::Stage;
    use crate::core::model::*;
    use chrono::Utc;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::net::Ipv4Addr;

    fn render(app: &App, progress: Option<ProgressSnapshot>) -> String {
        let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
        terminal.draw(|f| draw(f, app, progress)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    fn sample_report() -> ScanReport {
        let mut host = Host::new(Ipv4Addr::new(192, 168, 1, 1), HostStatus::Up);
        host.is_gateway = true;
        let mut port = PortResult::open(23, Some(2));
        port.service = Some(Service {
            name: "telnet".into(),
            product: None,
            version: None,
            banner: None,
            tls: false,
            confidence: Confidence::saturating(85),
        });
        host.ports.push(port);
        ScanReport {
            schema_version: 1,
            tool_version: "0".into(),
            command: "audit".into(),
            targets: vec!["192.168.1.1".into()],
            started_at: Utc::now(),
            finished_at: Utc::now(),
            interrupted: false,
            stages: Stage::ALL.to_vec(),
            network: NetworkContext::default(),
            hosts_probed: 1,
            ports_per_host: 100,
            hosts: vec![host],
            findings: vec![Finding {
                id: "NH-SVC-001".into(),
                title: "Telnet expuesto".into(),
                description: "Telnet en claro".into(),
                severity: Severity::High,
                status: FindingStatus::Confirmed,
                host: Ipv4Addr::new(192, 168, 1, 1),
                port: Some(23),
                evidence: vec![],
                cves: vec![],
                recommendation: "Use SSH".into(),
            }],
            warnings: vec![],
        }
    }

    #[test]
    fn todas_las_vistas_se_dibujan() {
        let mut app = App::new("192.168.1.1".into(), true);
        app.show_report(sample_report(), Some(3));
        let expected = [
            (View::Dashboard, "Riesgo ALTO"),
            (View::Devices, "gateway"),
            (View::Ports, "23/tcp"),
            (View::Services, "telnet"),
            (View::Risks, "Recomendación"),
            (View::History, "Historial"),
            (View::Settings, "Concurrencia"),
        ];
        for (view, text) in expected {
            app.view = view;
            let screen = render(&app, None);
            assert!(screen.contains(text), "{view:?} no muestra «{text}»");
            assert!(screen.contains("NetHunter"));
        }
    }

    #[test]
    fn progreso_visible_durante_la_operacion() {
        let mut app = App::new("10.0.0.0/24".into(), true);
        app.scanning = true;
        let snap = ProgressSnapshot {
            stage: Some(Stage::PortScan),
            total: 200,
            done: 50,
            found: 3,
        };
        let screen = render(&app, Some(snap));
        assert!(screen.contains("escaneo de puertos TCP: 50/200"));
        assert!(screen.contains("25%"));
    }

    #[test]
    fn panel_vacio_y_terminal_pequena() {
        let app = App::new(String::new(), false);
        assert!(render(&app, None).contains("Aún no hay resultados"));
        let mut terminal = Terminal::new(TestBackend::new(30, 8)).unwrap();
        terminal.draw(|f| draw(f, &app, None)).unwrap();
    }
}
