//! Errores del dominio y su correspondencia con los códigos de salida del proceso.
//!
//! Todas las capas de la biblioteca devuelven [`NetHunterError`]. Solo la capa CLI
//! (y `main.rs`) usa `anyhow` para añadir contexto y traducir el error final a un
//! [`ExitStatus`].

use std::path::PathBuf;

use thiserror::Error;

/// Resultado estándar de la biblioteca.
pub type Result<T> = std::result::Result<T, NetHunterError>;

/// Códigos de salida documentados de `nethunter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// La operación terminó correctamente.
    Success,
    /// Error inesperado (E/S, red, etc.).
    Failure,
    /// Uso incorrecto de la CLI (argumentos inválidos o incompatibles). Lo emite `clap`.
    Usage,
    /// Entrada inválida: objetivo, puertos, archivo de alcance o configuración.
    InvalidInput,
    /// El objetivo está fuera del alcance autorizado.
    Unauthorized,
    /// Operación cancelada por el usuario (Ctrl+C).
    Interrupted,
}

impl ExitStatus {
    /// Valor numérico que se devuelve al sistema operativo.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Failure => 1,
            Self::Usage => 2,
            Self::InvalidInput => 3,
            Self::Unauthorized => 4,
            Self::Interrupted => 130,
        }
    }
}

/// Error del dominio de NetHunter.
#[derive(Debug, Error)]
pub enum NetHunterError {
    /// El texto no describe un objetivo IPv4 válido.
    #[error("objetivo inválido «{input}»: {reason}")]
    InvalidTarget {
        /// Texto original introducido por el usuario.
        input: String,
        /// Motivo del rechazo.
        reason: String,
    },

    /// La especificación de puertos es inválida.
    #[error("especificación de puertos inválida «{input}»: {reason}")]
    InvalidPorts {
        /// Texto original introducido por el usuario.
        input: String,
        /// Motivo del rechazo.
        reason: String,
    },

    /// Un parámetro de configuración está fuera de rango o es incoherente.
    #[error("configuración inválida: {0}")]
    InvalidConfig(String),

    /// El archivo de alcance no se pudo leer o es inválido.
    #[error("archivo de alcance «{}»: {reason}", path.display())]
    InvalidScope {
        /// Ruta del archivo de alcance.
        path: PathBuf,
        /// Motivo del rechazo.
        reason: String,
    },

    /// El objetivo está fuera del alcance autorizado o es una red prohibida.
    #[error("objetivo no autorizado {target}: {reason}")]
    Unauthorized {
        /// Objetivo rechazado.
        target: String,
        /// Motivo del rechazo.
        reason: String,
    },

    /// Los objetivos suman más hosts de los permitidos.
    #[error(
        "los objetivos suman {count} hosts y el máximo permitido es {max} (ajústelo con --max-hosts)"
    )]
    TooManyHosts {
        /// Hosts solicitados (antes de deduplicar y aplicar exclusiones).
        count: u64,
        /// Límite configurado.
        max: u64,
    },

    /// Tras aplicar las exclusiones no queda ningún host que escanear.
    #[error("tras aplicar las exclusiones no queda ningún host que escanear")]
    NoHostsLeft,

    /// La base de datos OUI indicada no se pudo usar.
    #[error("base de datos OUI «{}»: {reason}", path.display())]
    InvalidOuiDb {
        /// Ruta del archivo.
        path: PathBuf,
        /// Motivo del rechazo.
        reason: String,
    },

    /// El usuario canceló la operación (Ctrl+C). Los resultados parciales ya se emitieron.
    #[error("operación cancelada por el usuario; los resultados son parciales")]
    Interrupted,

    /// Error del historial (SQLite).
    #[error("historial: {0}")]
    Storage(String),

    /// La auditoría pedida no existe en el historial.
    #[error("no existe la auditoría #{0} en el historial (consulte «nethunter history»)")]
    AuditNotFound(i64),

    /// Error de entrada/salida.
    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),
}

impl NetHunterError {
    /// Código de salida que corresponde a este error.
    #[must_use]
    pub const fn exit_status(&self) -> ExitStatus {
        match self {
            Self::InvalidTarget { .. }
            | Self::InvalidPorts { .. }
            | Self::InvalidConfig(_)
            | Self::InvalidScope { .. }
            | Self::TooManyHosts { .. }
            | Self::NoHostsLeft
            | Self::InvalidOuiDb { .. }
            | Self::AuditNotFound(_) => ExitStatus::InvalidInput,
            Self::Unauthorized { .. } => ExitStatus::Unauthorized,
            Self::Interrupted => ExitStatus::Interrupted,
            Self::Io(_) | Self::Storage(_) => ExitStatus::Failure,
        }
    }

    /// Construye un [`NetHunterError::InvalidTarget`].
    pub(crate) fn invalid_target(input: &str, reason: impl Into<String>) -> Self {
        Self::InvalidTarget {
            input: input.to_owned(),
            reason: reason.into(),
        }
    }

    /// Construye un [`NetHunterError::InvalidPorts`].
    pub(crate) fn invalid_ports(input: &str, reason: impl Into<String>) -> Self {
        Self::InvalidPorts {
            input: input.to_owned(),
            reason: reason.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codigos_de_salida_son_distintos_y_estables() {
        let codes = [
            ExitStatus::Success,
            ExitStatus::Failure,
            ExitStatus::Usage,
            ExitStatus::InvalidInput,
            ExitStatus::Unauthorized,
            ExitStatus::Interrupted,
        ]
        .map(ExitStatus::code);
        assert_eq!(codes, [0, 1, 2, 3, 4, 130]);
    }

    #[test]
    fn errores_se_mapean_al_codigo_correcto() {
        assert_eq!(
            NetHunterError::invalid_target("x", "y").exit_status(),
            ExitStatus::InvalidInput
        );
        let unauthorized = NetHunterError::Unauthorized {
            target: "8.8.8.8".into(),
            reason: "fuera de alcance".into(),
        };
        assert_eq!(unauthorized.exit_status(), ExitStatus::Unauthorized);
        assert_eq!(
            NetHunterError::Interrupted.exit_status(),
            ExitStatus::Interrupted
        );
    }
}
