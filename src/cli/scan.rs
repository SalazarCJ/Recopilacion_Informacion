//! Comandos que generan tráfico (`scan`, `ports`, `services`, `audit`): planificación,
//! ejecución, guardado en el historial y registro de la operación.

use chrono::Utc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::args::{PortArgs, ScanArgs, TuningArgs};
use super::{DEFAULT_TOP_PORTS, Options, open_store, output, progress_line};
use crate::core::target::parse_targets;
use crate::core::{
    Engine, NetHunterError, PortList, Progress, ScanConfig, ScanRequest, Scope, Stage,
};
use crate::storage::{Operation, Store};

/// Resultado de una operación correcta, para el registro.
struct Done {
    scope: String,
    dry_run: bool,
    interrupted: bool,
    audit_id: Option<i64>,
}

/// Ejecuta un comando de escaneo y registra la operación en el historial.
pub(super) async fn run(
    command: &str,
    stages: Vec<Stage>,
    args: &ScanArgs,
    opts: &Options,
) -> anyhow::Result<()> {
    let store = if args.no_save && args.dry_run {
        None
    } else {
        open_store(opts.db.as_deref(), false).await?
    };
    let result = execute(command, stages, args, opts, store.as_ref()).await;

    if let Some(store) = &store {
        let (scope, outcome, audit_id) = match &result {
            Ok(done) => {
                let outcome = match (done.dry_run, done.interrupted) {
                    (true, _) => "simulación",
                    (false, true) => "interrumpido",
                    (false, false) => "completado",
                };
                (done.scope.clone(), outcome.to_owned(), done.audit_id)
            }
            Err(err) => {
                let prefix = match super::exit_status(err) {
                    crate::core::ExitStatus::Unauthorized => "rechazado",
                    _ => "error",
                };
                let scope = args.scope.as_ref().map_or_else(
                    || "redes privadas (por defecto)".to_owned(),
                    |p| p.display().to_string(),
                );
                (scope, format!("{prefix}: {err:#}"), None)
            }
        };
        let op = Operation {
            at: Utc::now(),
            command: command.to_owned(),
            targets: args.targets.join(","),
            scope,
            dry_run: args.dry_run,
            outcome,
            audit_id,
        };
        if let Err(err) = store.log_operation(&op).await {
            warn!("no se pudo registrar la operación: {err}");
        }
    }

    match result {
        Ok(done) if done.interrupted => Err(NetHunterError::Interrupted.into()),
        Ok(_) => Ok(()),
        Err(err) => Err(err),
    }
}

async fn execute(
    command: &str,
    stages: Vec<Stage>,
    args: &ScanArgs,
    opts: &Options,
    store: Option<&Store>,
) -> anyhow::Result<Done> {
    let scope = match &args.scope {
        Some(path) => Scope::from_file(path)?,
        None => Scope::private_networks(),
    };
    let request = build_request(command, stages, args)?;
    let engine = Engine::new(scope);
    let plan = engine.plan(request)?;
    let scope_text = plan.scope.to_string();

    info!(
        command,
        scope = %plan.scope,
        hosts = plan.hosts.len(),
        connections = plan.estimated_connections,
        dry_run = args.dry_run,
        "operación autorizada"
    );

    if args.dry_run {
        output::print_plan(&plan, opts.json)?;
        return Ok(Done {
            scope: scope_text,
            dry_run: true,
            interrupted: false,
            audit_id: None,
        });
    }

    let engine = engine
        .load_resources(args.oui_db.clone(), args.cve_db.clone())
        .await?;
    let cancel = CancellationToken::new();
    let progress = Progress::new();
    let ctrl_c = spawn_ctrl_c_handler(cancel.clone());
    let ticker = progress_line::spawn(progress.clone(), opts.progress);
    let result = engine.execute(&plan, &cancel, &progress).await;
    ctrl_c.abort();
    progress_line::finish(ticker).await;
    let report = result?;

    for warning in &report.warnings {
        warn!("{warning}");
    }
    let audit_id = match store.filter(|_| !args.no_save) {
        Some(store) => match store.save(&report).await {
            Ok(id) => Some(id),
            Err(err) => {
                warn!("no se pudo guardar en el historial: {err}");
                None
            }
        },
        None => None,
    };
    output::print_report(&report, opts.json)?;
    if let Some(id) = audit_id {
        eprintln!("Guardado en el historial como #{id} (nethunter report --audit {id})");
    }
    Ok(Done {
        scope: scope_text,
        dry_run: false,
        interrupted: report.interrupted,
        audit_id,
    })
}

/// Cancela `token` con el primer Ctrl+C.
fn spawn_ctrl_c_handler(token: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            warn!(
                "cancelando: se esperan las sondas en curso y se muestran los resultados parciales"
            );
            token.cancel();
        }
    })
}

fn build_request(
    command: &str,
    stages: Vec<Stage>,
    args: &ScanArgs,
) -> crate::core::Result<ScanRequest> {
    let needs_ports = stages.iter().any(|s| s.needs_ports());
    Ok(ScanRequest {
        command: command.to_owned(),
        targets: parse_targets(&args.targets)?,
        excludes: parse_targets(&args.exclude)?,
        ports: resolve_ports(&args.ports, needs_ports)?,
        stages,
        config: build_config(&args.tuning)?,
    })
}

fn resolve_ports(args: &PortArgs, needs_ports: bool) -> crate::core::Result<Option<PortList>> {
    match (&args.ports, args.top_ports) {
        (Some(spec), _) => PortList::parse(spec).map(Some),
        (None, Some(n)) => PortList::top(n).map(Some),
        (None, None) if needs_ports => PortList::top(DEFAULT_TOP_PORTS).map(Some),
        (None, None) => Ok(None),
    }
}

fn build_config(args: &TuningArgs) -> crate::core::Result<ScanConfig> {
    ScanConfig::new(args.concurrency, args.timeout_ms, args.rate, args.max_hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puertos_por_defecto_solo_si_hacen_falta() {
        let none = PortArgs {
            ports: None,
            top_ports: None,
        };
        assert!(resolve_ports(&none, false).unwrap().is_none());
        assert_eq!(
            resolve_ports(&none, true).unwrap().unwrap().len(),
            DEFAULT_TOP_PORTS
        );
        let explicit = PortArgs {
            ports: Some("22".into()),
            top_ports: None,
        };
        assert_eq!(
            resolve_ports(&explicit, false).unwrap().unwrap().ports(),
            &[22]
        );
    }
}
