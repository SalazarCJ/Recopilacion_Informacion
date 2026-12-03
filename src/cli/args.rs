//! Definición declarativa de la CLI (`clap` derive). Sin lógica de negocio.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::core::config::{
    DEFAULT_CONCURRENCY, DEFAULT_MAX_HOSTS, DEFAULT_RATE, DEFAULT_TIMEOUT_MS,
};

const ABOUT: &str = "NetHunter — Network Intelligence Scanner";

const LONG_ABOUT: &str = "NetHunter — Network Intelligence Scanner\n\n\
Herramienta de auditoría de redes DEFENSIVA. Úsela solo sobre sistemas que le pertenecen \
o para los que tiene autorización expresa y por escrito.\n\n\
Sin --scope solo se permiten redes privadas, loopback y link-local.";

const AFTER_HELP: &str = "Códigos de salida:\n  \
0  correcto\n  \
1  error inesperado\n  \
2  uso incorrecto de la CLI\n  \
3  entrada inválida (objetivo, puertos, alcance, configuración)\n  \
4  objetivo fuera del alcance autorizado\n  \
130 cancelado por el usuario";

/// Argumentos de nivel superior.
#[derive(Debug, Parser)]
#[command(name = "nethunter", version, about = ABOUT, long_about = LONG_ABOUT, after_help = AFTER_HELP)]
pub struct Cli {
    /// Aumenta el detalle del registro en stderr (-v info, -vv debug, -vvv trace).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Solo muestra errores en el registro.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Emite la salida en JSON en lugar de texto.
    #[arg(long, global = true)]
    pub json: bool,

    /// Base de datos del historial (por defecto ~/.local/share/nethunter/nethunter.db).
    #[arg(long, value_name = "ARCHIVO", env = "NETHUNTER_DB", global = true)]
    pub db: Option<PathBuf>,

    /// Comando a ejecutar.
    #[command(subcommand)]
    pub command: Command,
}

/// Comandos disponibles.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Descubre hosts activos en los objetivos (añade --ports/--top-ports para escanear puertos).
    Scan(ScanArgs),
    /// Escanea puertos TCP (por defecto, top 100).
    Ports(ScanArgs),
    /// Escanea puertos e identifica los servicios que escuchan.
    Services(ScanArgs),
    /// Auditoría completa: descubrimiento, puertos, servicios, protocolos y riesgos.
    Audit(ScanArgs),
    /// Genera un informe (HTML o JSON) de una auditoría del historial.
    Report(ReportArgs),
    /// Lista el historial de auditorías o el registro de operaciones.
    History(HistoryArgs),
    /// Compara dos auditorías del historial (hosts, puertos, servicios y hallazgos).
    Diff(DiffArgs),
    /// Muestra las interfaces de red locales y el gateway (no genera tráfico).
    Interfaces,
    /// Abre el panel interactivo en la terminal.
    Tui,
}

/// Argumentos comunes de todos los comandos que generan tráfico.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Objetivos: IPv4, CIDR (10.0.0.0/24) o rango (10.0.0.1-50). Repetible o separado por comas.
    #[arg(
        short,
        long = "target",
        value_name = "OBJETIVO",
        required = true,
        value_delimiter = ','
    )]
    pub targets: Vec<String>,

    /// Objetivos a excluir (mismos formatos que --target).
    #[arg(long, value_name = "OBJETIVO", value_delimiter = ',')]
    pub exclude: Vec<String>,

    /// Archivo con el alcance autorizado (una red por línea, «#» para comentarios).
    #[arg(long, value_name = "ARCHIVO", env = "NETHUNTER_SCOPE")]
    pub scope: Option<PathBuf>,

    /// Base de datos OUI (formato IEEE, Wireshark o Nmap). Por defecto, la del sistema.
    #[arg(long, value_name = "ARCHIVO", env = "NETHUNTER_OUI_DB")]
    pub oui_db: Option<PathBuf>,

    /// Catálogo CVE/EOL adicional en JSON (mismo formato que data/cve_catalog.json).
    #[arg(long, value_name = "ARCHIVO", env = "NETHUNTER_CVE_DB")]
    pub cve_db: Option<PathBuf>,

    #[command(flatten)]
    #[allow(missing_docs)]
    pub ports: PortArgs,

    #[command(flatten)]
    #[allow(missing_docs)]
    pub tuning: TuningArgs,

    /// Valida y muestra el plan sin enviar tráfico de red.
    #[arg(long)]
    pub dry_run: bool,

    /// No guarda el resultado en el historial.
    #[arg(long)]
    pub no_save: bool,
}

/// Selección de puertos.
#[derive(Debug, Args)]
pub struct PortArgs {
    /// Puertos: lista y rangos, p. ej. 22,80,443,8000-8100.
    #[arg(short, long, value_name = "PUERTOS", conflicts_with = "top_ports")]
    pub ports: Option<String>,

    /// Escanea los N puertos más relevantes (1-65535).
    #[arg(long, value_name = "N")]
    pub top_ports: Option<usize>,
}

/// Control de rendimiento y límites de seguridad.
#[derive(Debug, Args)]
pub struct TuningArgs {
    /// Conexiones simultáneas máximas (1-2048).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_CONCURRENCY)]
    pub concurrency: usize,

    /// Timeout de cada sonda en milisegundos (50-60000).
    #[arg(long, value_name = "MS", default_value_t = DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,

    /// Nuevas conexiones por segundo como máximo (1-20000).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_RATE)]
    pub rate: u32,

    /// Hosts máximos por operación (1-65536).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_HOSTS)]
    pub max_hosts: u32,
}

/// Formato de informe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Informe HTML autocontenido.
    Html,
    /// Exportación JSON.
    Json,
}

/// Argumentos del comando `report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Formato del informe.
    #[arg(short, long, value_enum, default_value_t = ReportFormat::Html)]
    pub format: ReportFormat,

    /// Auditoría de origen (por defecto, la más reciente del historial).
    #[arg(long, value_name = "ID")]
    pub audit: Option<i64>,

    /// Archivo de salida (por defecto, stdout).
    #[arg(long, value_name = "ARCHIVO")]
    pub out: Option<PathBuf>,
}

/// Argumentos del comando `history`.
#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Número máximo de entradas.
    #[arg(long, value_name = "N", default_value_t = 20)]
    pub limit: u32,

    /// Muestra el registro de operaciones en lugar de las auditorías.
    #[arg(long)]
    pub operations: bool,
}

/// Argumentos del comando `diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Auditoría anterior.
    #[arg(value_name = "ANTERIOR")]
    pub old: i64,

    /// Auditoría posterior.
    #[arg(value_name = "POSTERIOR")]
    pub new: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definicion_de_clap_es_coherente() {
        Cli::command().debug_assert();
    }

    #[test]
    fn objetivos_separados_por_comas() {
        let cli = Cli::try_parse_from([
            "nethunter",
            "ports",
            "-t",
            "10.0.0.1,10.0.0.2",
            "-t",
            "10.0.0.3",
        ])
        .unwrap();
        let Command::Ports(args) = cli.command else {
            panic!("se esperaba el comando ports");
        };
        assert_eq!(args.targets, ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    }

    #[test]
    fn ports_y_top_ports_son_excluyentes() {
        let res = Cli::try_parse_from([
            "nethunter",
            "ports",
            "-t",
            "10.0.0.1",
            "-p",
            "22",
            "--top-ports",
            "10",
        ]);
        assert!(res.is_err());
    }

    #[test]
    fn target_es_obligatorio() {
        assert!(Cli::try_parse_from(["nethunter", "scan"]).is_err());
    }
}
