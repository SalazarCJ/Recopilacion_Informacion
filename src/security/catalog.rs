//! Catálogo de vulnerabilidades conocidas (CVE) y software fuera de soporte (EOL).
//!
//! El catálogo base va embebido (`data/cve_catalog.json`); `--cve-db` añade entradas
//! propias con el mismo formato. Las coincidencias son **informativas**: dependen solo de
//! la versión anunciada.

use std::path::Path;

use serde::Deserialize;

use super::version::{compare, is_comparable};
use crate::core::error::{NetHunterError, Result};
use crate::core::model::Severity;

const EMBEDDED: &str = include_str!("../../data/cve_catalog.json");

/// Tipo de entrada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Vulnerabilidad con identificador CVE.
    Cve,
    /// Software fuera de soporte.
    Eol,
}

/// Rango de versiones afectadas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRange {
    /// Primera versión afectada (incluida).
    #[serde(default)]
    pub from: Option<String>,
    /// Primera versión corregida (excluida).
    #[serde(default)]
    pub to_excluding: Option<String>,
    /// Única versión afectada.
    #[serde(default)]
    pub exact: Option<String>,
}

impl VersionRange {
    /// Indica si `version` está dentro del rango.
    #[must_use]
    pub fn contains(&self, version: &str) -> bool {
        use std::cmp::Ordering::{Equal, Greater, Less};
        if let Some(exact) = &self.exact {
            return compare(version, exact) == Equal;
        }
        let after_start = self
            .from
            .as_deref()
            .is_none_or(|from| matches!(compare(version, from), Greater | Equal));
        let before_end = self
            .to_excluding
            .as_deref()
            .is_none_or(|to| compare(version, to) == Less);
        (self.from.is_some() || self.to_excluding.is_some()) && after_start && before_end
    }
}

/// Entrada del catálogo.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CatalogEntry {
    /// `CVE-AAAA-NNNN` o identificador EOL.
    pub id: String,
    /// Tipo de entrada.
    pub kind: EntryKind,
    /// Producto (como lo nombra la detección de servicios, sin distinguir mayúsculas).
    pub product: String,
    /// Severidad.
    pub severity: Severity,
    /// Título.
    pub title: String,
    /// Descripción.
    pub description: String,
    /// Recomendación.
    pub recommendation: String,
    /// Rangos afectados.
    pub affected: Vec<VersionRange>,
    /// Referencias.
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CatalogFile {
    entries: Vec<CatalogEntry>,
}

/// Catálogo cargado.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: Vec<CatalogEntry>,
}

impl Catalog {
    /// Catálogo embebido.
    ///
    /// # Errors
    ///
    /// Solo si el JSON embebido es inválido (lo comprueban los tests).
    pub fn embedded() -> Result<Self> {
        Self::parse(EMBEDDED).map_err(|reason| {
            NetHunterError::InvalidConfig(format!("catálogo CVE embebido inválido: {reason}"))
        })
    }

    /// Parsea un catálogo JSON.
    ///
    /// # Errors
    ///
    /// Mensaje del error de formato.
    pub fn parse(json: &str) -> std::result::Result<Self, String> {
        let file: CatalogFile = serde_json::from_str(json).map_err(|err| err.to_string())?;
        if let Some(bad) = file.entries.iter().find(|e| e.affected.is_empty()) {
            return Err(format!(
                "la entrada {} no declara versiones afectadas",
                bad.id
            ));
        }
        Ok(Self {
            entries: file.entries,
        })
    }

    /// Añade las entradas de un archivo JSON.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidConfig`] si no se puede leer o es inválido.
    pub fn extend_from_file(&mut self, path: &Path) -> Result<()> {
        let invalid = |reason: String| {
            NetHunterError::InvalidConfig(format!("catálogo CVE «{}»: {reason}", path.display()))
        };
        let json = std::fs::read_to_string(path).map_err(|err| invalid(err.to_string()))?;
        let extra = Self::parse(&json).map_err(invalid)?;
        self.entries.extend(extra.entries);
        Ok(())
    }

    /// Entradas que afectan a `product` `version`.
    pub fn matches<'a>(
        &'a self,
        product: &'a str,
        version: &'a str,
    ) -> impl Iterator<Item = &'a CatalogEntry> {
        let comparable = is_comparable(version);
        self.entries.iter().filter(move |entry| {
            comparable
                && entry.product.eq_ignore_ascii_case(product)
                && entry.affected.iter().any(|range| range.contains(version))
        })
    }

    /// Número de entradas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Indica si no hay entradas.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids<'a>(catalog: &'a Catalog, product: &'a str, version: &'a str) -> Vec<&'a str> {
        catalog
            .matches(product, version)
            .map(|e| e.id.as_str())
            .collect()
    }

    #[test]
    fn catalogo_embebido_valido() {
        let catalog = Catalog::embedded().unwrap();
        assert!(catalog.len() >= 10);
    }

    #[test]
    fn coincidencias_openssh() {
        let c = Catalog::embedded().unwrap();
        assert_eq!(
            ids(&c, "OpenSSH", "8.9p1"),
            ["CVE-2024-6387", "CVE-2023-48795"]
        );
        assert_eq!(ids(&c, "openssh", "9.7p1"), ["CVE-2024-6387"]);
        assert!(ids(&c, "OpenSSH", "9.8p1").is_empty());
        assert!(ids(&c, "OpenSSH", "10.6").is_empty());
        assert_eq!(
            ids(&c, "OpenSSH", "7.4"),
            ["CVE-2023-48795", "CVE-2018-15473"]
        );
        assert!(ids(&c, "OpenSSH", "4.3p2").contains(&"CVE-2024-6387"));
    }

    #[test]
    fn coincidencias_exactas_y_rangos() {
        let c = Catalog::embedded().unwrap();
        assert_eq!(ids(&c, "vsftpd", "2.3.4"), ["CVE-2011-2523"]);
        assert!(ids(&c, "vsftpd", "3.0.3").is_empty());
        assert_eq!(ids(&c, "ProFTPD", "1.3.5"), ["CVE-2015-3306"]);
        assert!(ids(&c, "ProFTPD", "1.3.5a").is_empty());
        assert_eq!(
            ids(&c, "Apache httpd", "2.4.49"),
            ["CVE-2021-41773", "CVE-2021-42013"]
        );
        assert_eq!(ids(&c, "Apache httpd", "2.2.15"), ["EOL-APACHE"]);
        assert_eq!(ids(&c, "Dropbear", "2020.80"), ["CVE-2023-48795"]);
        assert_eq!(
            ids(&c, "OpenSSL", "1.0.1f"),
            ["CVE-2014-0160", "EOL-OPENSSL"]
        );
        assert_eq!(ids(&c, "PHP", "7.4.3"), ["EOL-PHP"]);
        assert!(ids(&c, "PHP", "8.3.1").is_empty());
    }

    #[test]
    fn versiones_no_comparables_no_coinciden() {
        let c = Catalog::embedded().unwrap();
        assert!(ids(&c, "OpenSSH", "").is_empty());
        assert!(ids(&c, "OpenSSH", "desconocida").is_empty());
    }

    #[test]
    fn catalogo_invalido() {
        assert!(Catalog::parse("{}").is_err());
        let sin_rangos = r#"{"entries":[{"id":"X","kind":"cve","product":"p","severity":"low",
            "title":"t","description":"d","recommendation":"r","affected":[]}]}"#;
        assert!(Catalog::parse(sin_rangos).unwrap_err().contains("X"));
    }

    #[test]
    fn rango_vacio_no_coincide() {
        assert!(!VersionRange::default().contains("1.0"));
    }
}
