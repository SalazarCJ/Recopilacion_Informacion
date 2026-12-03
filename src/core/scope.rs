//! Alcance autorizado: qué redes pueden escanearse.
//!
//! Política:
//!
//! 1. Las redes de [`FORBIDDEN`] (multidifusión, reservadas, `0.0.0.0/8`) **nunca** se
//!    escanean, aunque aparezcan en el archivo de alcance.
//! 2. Sin archivo de alcance solo se permiten redes privadas, loopback y link-local.
//! 3. Con `--scope <ARCHIVO>` solo se permite lo declarado en el archivo (una entrada por
//!    línea, comentarios con `#`). Un objetivo debe estar **completamente** contenido en
//!    el alcance.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::error::{NetHunterError, Result};
use super::target::{Ipv4Interval, TargetSpec};

/// Redes que nunca se escanean, con el motivo que se muestra al usuario.
pub const FORBIDDEN: &[(Ipv4Interval, &str)] = &[
    (
        Ipv4Interval::cidr([0, 0, 0, 0], 8),
        "red «este host» 0.0.0.0/8 (RFC 1122)",
    ),
    (
        Ipv4Interval::cidr([224, 0, 0, 0], 4),
        "multidifusión 224.0.0.0/4",
    ),
    (
        Ipv4Interval::cidr([240, 0, 0, 0], 4),
        "reservada / difusión limitada 240.0.0.0/4",
    ),
];

/// Redes permitidas por defecto cuando no se indica un archivo de alcance.
pub const DEFAULT_ALLOWED: &[Ipv4Interval] = &[
    Ipv4Interval::cidr([10, 0, 0, 0], 8),
    Ipv4Interval::cidr([172, 16, 0, 0], 12),
    Ipv4Interval::cidr([192, 168, 0, 0], 16),
    Ipv4Interval::cidr([127, 0, 0, 0], 8),
    Ipv4Interval::cidr([169, 254, 0, 0], 16),
];

/// Origen del alcance autorizado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "path", rename_all = "snake_case")]
pub enum ScopeSource {
    /// Alcance por defecto: redes privadas, loopback y link-local.
    PrivateNetworks,
    /// Alcance declarado en un archivo.
    File(PathBuf),
}

impl fmt::Display for ScopeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateNetworks => {
                f.write_str("redes privadas, loopback y link-local (por defecto)")
            }
            Self::File(path) => write!(f, "archivo {}", path.display()),
        }
    }
}

/// Conjunto de redes autorizadas para el escaneo.
#[derive(Debug, Clone)]
pub struct Scope {
    source: ScopeSource,
    allowed: Vec<Ipv4Interval>,
}

impl Scope {
    /// Alcance por defecto ([`DEFAULT_ALLOWED`]).
    #[must_use]
    pub fn private_networks() -> Self {
        Self {
            source: ScopeSource::PrivateNetworks,
            allowed: Ipv4Interval::merge(DEFAULT_ALLOWED.to_vec()),
        }
    }

    /// Carga el alcance desde un archivo de texto.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidScope`] si el archivo no se puede leer, contiene una
    /// entrada inválida o no declara ninguna red.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content =
            std::fs::read_to_string(path).map_err(|err| NetHunterError::InvalidScope {
                path: path.to_owned(),
                reason: format!("no se pudo leer: {err}"),
            })?;
        Self::parse(path, &content)
    }

    /// Parsea el contenido de un archivo de alcance (`path` solo se usa en mensajes).
    ///
    /// # Errors
    ///
    /// Igual que [`Self::from_file`].
    pub fn parse(path: &Path, content: &str) -> Result<Self> {
        let invalid = |reason: String| NetHunterError::InvalidScope {
            path: path.to_owned(),
            reason,
        };
        let mut allowed = Vec::new();
        for (number, line) in content.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            let spec = TargetSpec::parse(entry)
                .map_err(|err| invalid(format!("línea {}: {err}", number + 1)))?;
            allowed.push(spec.interval());
        }
        if allowed.is_empty() {
            return Err(invalid("no declara ninguna red autorizada".into()));
        }
        Ok(Self {
            source: ScopeSource::File(path.to_owned()),
            allowed: Ipv4Interval::merge(allowed),
        })
    }

    /// Origen del alcance.
    #[must_use]
    pub const fn source(&self) -> &ScopeSource {
        &self.source
    }

    /// Comprueba que el objetivo puede escanearse.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Unauthorized`] si el objetivo toca una red prohibida o no está
    /// completamente contenido en el alcance.
    pub fn authorize(&self, target: &TargetSpec) -> Result<()> {
        let span = target.interval();
        let unauthorized = |reason: String| NetHunterError::Unauthorized {
            target: target.to_string(),
            reason,
        };
        if let Some((_, label)) = FORBIDDEN.iter().find(|(net, _)| net.intersects(&span)) {
            return Err(unauthorized(format!(
                "incluye direcciones de {label}, que nunca se escanean"
            )));
        }
        if self.allowed.iter().any(|net| net.contains(&span)) {
            return Ok(());
        }
        Err(unauthorized(match &self.source {
            ScopeSource::PrivateNetworks => "está fuera de las redes privadas permitidas por \
                 defecto; declare el alcance autorizado con --scope <ARCHIVO>"
                .into(),
            ScopeSource::File(path) => {
                format!("no está dentro del alcance declarado en {}", path.display())
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(s: &str) -> TargetSpec {
        TargetSpec::parse(s).unwrap()
    }

    #[test]
    fn por_defecto_permite_redes_privadas() {
        let scope = Scope::private_networks();
        for t in [
            "10.1.2.3",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "127.0.0.1",
            "169.254.10.10",
        ] {
            assert!(scope.authorize(&spec(t)).is_ok(), "debería permitir {t}");
        }
    }

    #[test]
    fn por_defecto_rechaza_redes_publicas_y_parciales() {
        let scope = Scope::private_networks();
        for t in [
            "8.8.8.8",
            "172.32.0.1",
            "192.168.255.0-192.169.0.10",
            "100.64.0.1",
        ] {
            assert!(
                matches!(
                    scope.authorize(&spec(t)),
                    Err(NetHunterError::Unauthorized { .. })
                ),
                "debería rechazar {t}"
            );
        }
    }

    #[test]
    fn redes_prohibidas_nunca_se_permiten() {
        let scope = Scope::parse(Path::new("alcance.txt"), "0.0.0.0/0").unwrap();
        for t in ["224.0.0.1", "255.255.255.255", "0.0.0.0", "239.0.0.0/8"] {
            let err = scope.authorize(&spec(t)).unwrap_err();
            assert!(err.to_string().contains("nunca se escanean"), "{t}: {err}");
        }
        assert!(scope.authorize(&spec("8.8.8.8")).is_ok());
    }

    #[test]
    fn archivo_de_alcance_con_comentarios_y_redes_contiguas() {
        let content = "# laboratorio\n203.0.113.0/25\n\n203.0.113.128/25  # segunda mitad\n";
        let scope = Scope::parse(Path::new("alcance.txt"), content).unwrap();
        assert!(scope.authorize(&spec("203.0.113.0/24")).is_ok());
        assert!(scope.authorize(&spec("203.0.114.1")).is_err());
        // Con archivo, las redes privadas solo se permiten si se declaran.
        assert!(scope.authorize(&spec("192.168.1.1")).is_err());
    }

    #[test]
    fn archivo_de_alcance_invalido() {
        let vacio = Scope::parse(Path::new("a.txt"), "# nada\n\n");
        assert!(matches!(vacio, Err(NetHunterError::InvalidScope { .. })));
        let malo = Scope::parse(Path::new("a.txt"), "10.0.0.0/8\nnoesip\n").unwrap_err();
        assert!(malo.to_string().contains("línea 2"));
    }
}
