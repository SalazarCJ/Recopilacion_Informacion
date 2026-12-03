//! Panel interactivo en terminal (fase 8), con Ratatui y Crossterm.
//!
//! - [`app`]: estado y teclas (sin E/S, probado con eventos sintéticos).
//! - [`ui`]: dibujo (probado con `TestBackend`).
//! - Este módulo: bucle de eventos que ejecuta las acciones con el **mismo motor** que la
//!   CLI ([`Engine::plan`] y [`Engine::execute`]), guarda en el historial y muestra el
//!   progreso en vivo. Las operaciones corren en una tarea Tokio y se cancelan con `c`.

pub mod app;
pub mod ui;

use std::time::Duration;

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::core::Result;
use crate::core::engine::stages_for;
use crate::core::model::ScanReport;
use crate::core::target::parse_targets;
use crate::core::{Engine, PortList, Progress, ScanConfig, ScanRequest, Scope};
use crate::storage::Store;
use app::{Action, App};

/// Intervalo de refresco de la pantalla.
const TICK: Duration = Duration::from_millis(100);

/// Operación en segundo plano.
struct Running {
    cancel: CancellationToken,
    progress: Progress,
    result: oneshot::Receiver<std::result::Result<(ScanReport, Option<i64>), String>>,
}

/// Abre la TUI hasta que el usuario salga. Restaura la terminal también si hay errores.
///
/// # Errors
///
/// Error de E/S de la terminal.
pub async fn run(store: Option<Store>) -> Result<()> {
    let handle = Handle::current();
    // El bucle de eventos es bloqueante (crossterm); se ejecuta fuera de los hilos async
    // para que las tareas de escaneo sigan avanzando.
    tokio::task::block_in_place(move || {
        let mut terminal = ratatui::try_init()?;
        let result = event_loop(&mut terminal, &handle, store);
        ratatui::try_restore()?;
        result
    })
}

fn event_loop(terminal: &mut DefaultTerminal, handle: &Handle, store: Option<Store>) -> Result<()> {
    let mut app = App::new(String::new(), store.is_some());
    let mut running: Option<Running> = None;
    refresh_history(&mut app, handle, store.as_ref());

    loop {
        let snapshot = running.as_ref().map(|r| r.progress.snapshot());
        terminal.draw(|frame| ui::draw(frame, &app, snapshot))?;

        if event::poll(TICK)? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match app.handle_key(key) {
                        Action::None => {}
                        Action::Quit => break,
                        Action::StartScan => running = start_scan(&mut app, handle, store.clone()),
                        Action::CancelScan => {
                            if let Some(r) = &running {
                                r.cancel.cancel();
                                app.status =
                                    "Cancelando… se conservarán los resultados parciales.".into();
                            }
                        }
                        Action::RefreshHistory => refresh_history(&mut app, handle, store.as_ref()),
                        Action::LoadAudit(id) => load_audit(&mut app, handle, store.as_ref(), id),
                    }
                }
            }
        }

        if let Some(r) = &mut running {
            if let Ok(result) = r.result.try_recv() {
                running = None;
                app.scanning = false;
                match result {
                    Ok((report, id)) => {
                        app.status = match id {
                            Some(id) => format!("Operación terminada y guardada como #{id}."),
                            None => "Operación terminada (sin historial).".into(),
                        };
                        app.show_report(report, id);
                        app.view = app::View::Dashboard;
                        refresh_history(&mut app, handle, store.as_ref());
                    }
                    Err(err) => app.status = format!("Error: {err}"),
                }
            }
        }
    }

    if let Some(r) = running {
        r.cancel.cancel();
        // Espera breve a que la tarea guarde los resultados parciales.
        let _ = handle.block_on(tokio::time::timeout(Duration::from_secs(3), r.result));
    }
    Ok(())
}

/// Valida la petición con el mismo flujo que la CLI y lanza la operación en segundo plano.
fn start_scan(app: &mut App, handle: &Handle, store: Option<Store>) -> Option<Running> {
    let plan = match build_plan(app) {
        Ok(plan) => plan,
        Err(err) => {
            app.status = format!("No se puede iniciar: {err}");
            return None;
        }
    };
    let (engine, plan) = plan;
    let cancel = CancellationToken::new();
    let progress = Progress::new();
    let (tx, rx) = oneshot::channel();
    let (task_cancel, task_progress) = (cancel.clone(), progress.clone());
    handle.spawn(async move {
        let outcome = async {
            let engine = engine.load_resources(None, None).await?;
            let report = engine.execute(&plan, &task_cancel, &task_progress).await?;
            let id = match &store {
                Some(store) => Some(store.save(&report).await?),
                None => None,
            };
            Ok::<_, crate::core::NetHunterError>((report, id))
        }
        .await
        .map_err(|err| err.to_string());
        let _ = tx.send(outcome);
    });
    app.scanning = true;
    app.status = format!(
        "Operación «{}» en curso sobre {}…",
        app.settings.profile_name(),
        app.target
    );
    Some(Running {
        cancel,
        progress,
        result: rx,
    })
}

fn build_plan(app: &App) -> Result<(Engine, crate::core::ScanPlan)> {
    let settings = &app.settings;
    let command = settings.profile_name();
    let scope = if settings.scope.trim().is_empty() {
        Scope::private_networks()
    } else {
        Scope::from_file(std::path::Path::new(settings.scope.trim()))?
    };
    let targets: Vec<&str> = app
        .target
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    let stages = stages_for(command, false);
    let ports = if stages.iter().any(|s| s.needs_ports()) {
        Some(PortList::top(settings.top_ports)?)
    } else {
        None
    };
    let request = ScanRequest {
        command: format!("{command} (tui)"),
        targets: parse_targets(&targets)?,
        excludes: Vec::new(),
        ports,
        stages,
        config: ScanConfig::new(
            settings.concurrency,
            settings.timeout_ms,
            settings.rate,
            settings.max_hosts,
        )?,
    };
    let engine = Engine::new(scope);
    let plan = engine.plan(request)?;
    Ok((engine, plan))
}

fn refresh_history(app: &mut App, handle: &Handle, store: Option<&Store>) {
    if let Some(store) = store {
        match handle.block_on(store.list(200)) {
            Ok(list) => app.history = list,
            Err(err) => app.status = format!("Historial: {err}"),
        }
    }
}

fn load_audit(app: &mut App, handle: &Handle, store: Option<&Store>, id: i64) {
    let Some(store) = store else { return };
    match handle.block_on(store.load(id)) {
        Ok(report) => {
            app.show_report(report, Some(id));
            app.view = app::View::Dashboard;
            app.status = format!("Auditoría #{id} cargada.");
        }
        Err(err) => app.status = format!("No se pudo cargar #{id}: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_desde_la_tui_respeta_alcance_y_limites() {
        let mut app = App::new("8.8.8.8".into(), false);
        let err = build_plan(&app)
            .map(|_| ())
            .expect_err("objetivo público sin alcance");
        assert!(err.to_string().contains("no autorizado"));

        app.target = "127.0.0.1, 127.0.0.2".into();
        app.settings.profile = 3; // audit
        let (_, plan) = build_plan(&app).unwrap();
        assert_eq!(plan.hosts.len(), 2);
        assert_eq!(plan.stages.len(), 5);
        assert_eq!(plan.ports.as_ref().map(PortList::len), Some(100));
        assert_eq!(plan.command, "audit (tui)");
    }
}
