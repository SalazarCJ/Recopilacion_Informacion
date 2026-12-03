//! Punto de entrada del binario `nethunter`: parsea argumentos, configura el registro,
//! ejecuta el comando y traduce el resultado a un código de salida.

use std::process::ExitCode;

use clap::Parser;
use nethunter::cli::{self, Cli};

#[tokio::main]
async fn main() -> ExitCode {
    // `clap` termina el proceso con código 2 ante un uso incorrecto.
    let cli = Cli::parse();
    cli::init_logging(cli.verbose, cli.quiet);

    match cli::run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(cli::exit_status(&err).code())
        }
    }
}
