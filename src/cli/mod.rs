//! Capa de interfaz de línea de comandos.
//!
//! Traduce los argumentos a un [`crate::core::ScanRequest`], lo pasa al
//! [`crate::core::Engine`] y presenta el resultado. No contiene reglas de negocio: todas
//! las validaciones viven en [`crate::core`], de modo que la TUI reutiliza el mismo motor.

pub mod args;
mod history;
mod output;
mod progress_line;
mod scan;

pub use args::Cli;

use std::io::IsTerminal;
use std::path::PathBuf;

use tracing::warn;
use tracing_subscriber::EnvFilter;

use crate::core::engine::stages_for;
use crate::core::{ExitStatus, NetHunterError};
use crate::discovery::interfaces;
use crate::storage::Store;
use args::Command;

pub use crate::core::ports::DEFAULT_TOP_PORTS;

/// Opciones comunes de presentación y almacenamiento.
pub(crate) struct Options {
    pub json: bool,
    pub progress: bool,
    pub db: Option<PathBuf>,
}

/// Inicializa el registro de eventos en stderr.
///
/// `RUST_LOG` tiene prioridad sobre `-v`/`-q`. Llamarla más de una vez no tiene efecto.
pub fn init_logging(verbose: u8, quiet: bool) {
    let level = match (quiet, verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, 2) => "debug",
        (false, _) => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    // Si ya hay un suscriptor global (p. ej. en tests) se conserva el existente.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

/// Ejecuta el comando indicado.
///
/// # Errors
///
/// Cualquier error del dominio ([`NetHunterError`]) con contexto añadido; usar
/// [`exit_status`] para obtener el código de salida.
pub async fn run(cli: Cli) -> anyhow::Result<()> {
    let opts = Options {
        json: cli.json,
        progress: !cli.quiet && std::io::stderr().is_terminal(),
        db: cli.db,
    };
    match cli.command {
        Command::Scan(args) => {
            let with_ports = args.ports.ports.is_some() || args.ports.top_ports.is_some();
            scan::run("scan", stages_for("scan", with_ports), &args, &opts).await
        }
        Command::Ports(args) => scan::run("ports", stages_for("ports", true), &args, &opts).await,
        Command::Services(args) => {
            scan::run("services", stages_for("services", true), &args, &opts).await
        }
        Command::Audit(args) => scan::run("audit", stages_for("audit", true), &args, &opts).await,
        Command::Report(args) => history::report(&args, &opts).await,
        Command::History(args) => history::list(&args, &opts).await,
        Command::Diff(args) => history::diff(&args, &opts).await,
        Command::Interfaces => run_interfaces(opts.json),
        Command::Tui => {
            let store = open_store(opts.db.as_deref(), true).await?;
            crate::tui::run(store).await?;
            Ok(())
        }
    }
}

/// Código de salida que corresponde a un error devuelto por [`run`].
#[must_use]
pub fn exit_status(err: &anyhow::Error) -> ExitStatus {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<NetHunterError>())
        .map_or(ExitStatus::Failure, NetHunterError::exit_status)
}

/// Abre el historial. Si `required` es falso, un fallo se avisa y devuelve `None`.
///
/// # Errors
///
/// Solo si `required` y no se puede abrir.
pub(crate) async fn open_store(
    explicit: Option<&std::path::Path>,
    required: bool,
) -> crate::core::Result<Option<Store>> {
    let path = explicit.map(ToOwned::to_owned).or_else(Store::default_path);
    let Some(path) = path else {
        let err = NetHunterError::Storage(
            "no se pudo determinar la ruta del historial; indique --db".into(),
        );
        return if required {
            Err(err)
        } else {
            warn_no_store(&err)
        };
    };
    match Store::open(&path).await {
        Ok(store) => Ok(Some(store)),
        Err(err) if required => Err(err),
        Err(err) => warn_no_store(&err),
    }
}

fn warn_no_store(err: &NetHunterError) -> crate::core::Result<Option<Store>> {
    warn!("{err}; el resultado no se guardará en el historial");
    Ok(None)
}

fn run_interfaces(json: bool) -> anyhow::Result<()> {
    let context = crate::core::model::NetworkContext {
        interfaces: interfaces::list_interfaces()?,
        gateway: interfaces::default_gateway(),
    };
    output::print_interfaces(&context, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_status_atraviesa_el_contexto() {
        let err = anyhow::Error::from(NetHunterError::NoHostsLeft).context("al planificar");
        assert_eq!(exit_status(&err), ExitStatus::InvalidInput);
        assert_eq!(exit_status(&anyhow::anyhow!("otro")), ExitStatus::Failure);
    }
}
