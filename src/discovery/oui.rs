//! Identificación de fabricantes a partir del OUI (los tres primeros bytes de la MAC).
//!
//! La base de datos completa (~40 000 entradas, registro público del IEEE) se lee del
//! sistema si está instalada (`hwdata`, `ieee-data`, Wireshark o Nmap) o de `--oui-db`.
//! Si no hay ninguna, se usa una tabla mínima embebida, verificada contra el registro IEEE.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::core::error::{NetHunterError, Result};
use crate::core::model::MacAddress;

/// Rutas donde las distribuciones instalan bases de datos OUI, por orden de preferencia.
pub const SYSTEM_PATHS: &[&str] = &[
    "/usr/share/hwdata/oui.txt",
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/misc/oui.txt",
    "/usr/share/wireshark/manuf",
    "/usr/share/nmap/nmap-mac-prefixes",
];

/// Tabla mínima embebida: virtualización y placas habituales en laboratorios.
const BUILTIN: &[([u8; 3], &str)] = &[
    ([0x00, 0x50, 0x56], "VMware, Inc."),
    ([0x00, 0x0C, 0x29], "VMware, Inc."),
    ([0x00, 0x05, 0x69], "VMware, Inc."),
    ([0x08, 0x00, 0x27], "PCS Systemtechnik GmbH"),
    ([0x00, 0x15, 0x5D], "Microsoft Corporation"),
    ([0x00, 0x1C, 0x42], "Parallels, Inc."),
    ([0x00, 0x16, 0x3E], "Xensource, Inc."),
    ([0xB8, 0x27, 0xEB], "Raspberry Pi Foundation"),
    ([0xDC, 0xA6, 0x32], "Raspberry Pi Trading Ltd"),
    ([0xE4, 0x5F, 0x01], "Raspberry Pi Trading Ltd"),
    ([0xD8, 0x3A, 0xDD], "Raspberry Pi Trading Ltd"),
    ([0x2C, 0xCF, 0x67], "Raspberry Pi (Trading) Ltd"),
];

/// Prefijos de MAC virtuales conocidos que no están en el registro IEEE.
const VIRTUAL_PREFIXES: &[([u8; 3], &str)] = &[([0x52, 0x54, 0x00], "QEMU/KVM (MAC virtual)")];

/// Descripción para MAC administradas localmente sin prefijo conocido.
pub const LOCALLY_ADMINISTERED: &str = "MAC local (aleatoria o virtual)";

/// Origen de la base de datos OUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "path", rename_all = "snake_case")]
pub enum OuiSource {
    /// Tabla mínima embebida.
    Builtin,
    /// Archivo del sistema o indicado con `--oui-db`.
    File(PathBuf),
}

/// Base de datos OUI → fabricante.
#[derive(Debug, Clone)]
pub struct OuiDb {
    source: OuiSource,
    entries: HashMap<[u8; 3], String>,
}

impl OuiDb {
    /// Tabla mínima embebida.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            source: OuiSource::Builtin,
            entries: BUILTIN
                .iter()
                .map(|(oui, vendor)| (*oui, (*vendor).to_owned()))
                .collect(),
        }
    }

    /// Parsea una base de datos en formato IEEE (`oui.txt`), Wireshark (`manuf`) o Nmap
    /// (`nmap-mac-prefixes`). Las líneas no reconocidas se ignoran.
    #[must_use]
    pub fn parse(source: OuiSource, content: &str) -> Self {
        let parse_line = if content.contains("(hex)") {
            parse_ieee_line
        } else {
            parse_prefix_line
        };
        Self {
            source,
            entries: content.lines().filter_map(parse_line).collect(),
        }
    }

    /// Carga una base de datos desde un archivo.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidOuiDb`] si no se puede leer o no contiene entradas.
    pub fn load(path: &Path) -> Result<Self> {
        let invalid = |reason: String| NetHunterError::InvalidOuiDb {
            path: path.to_owned(),
            reason,
        };
        let bytes =
            std::fs::read(path).map_err(|err| invalid(format!("no se pudo leer: {err}")))?;
        let db = Self::parse(
            OuiSource::File(path.to_owned()),
            &String::from_utf8_lossy(&bytes),
        );
        if db.is_empty() {
            return Err(invalid("no contiene entradas OUI reconocibles".into()));
        }
        Ok(db)
    }

    /// Usa `explicit` si se indica; si no, la primera base de datos del sistema que se
    /// pueda cargar; si no hay ninguna, la tabla embebida.
    ///
    /// # Errors
    ///
    /// Solo si `explicit` se indica y no se puede cargar.
    pub fn locate(explicit: Option<&Path>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path);
        }
        Ok(SYSTEM_PATHS
            .iter()
            .find_map(|path| Self::load(Path::new(path)).ok())
            .unwrap_or_else(Self::builtin))
    }

    /// Fabricante (o descripción) de una MAC.
    #[must_use]
    pub fn lookup(&self, mac: MacAddress) -> Option<String> {
        let oui = mac.oui();
        if let Some(vendor) = self.entries.get(&oui) {
            return Some(vendor.clone());
        }
        if let Some((_, label)) = VIRTUAL_PREFIXES.iter().find(|(prefix, _)| *prefix == oui) {
            return Some((*label).to_owned());
        }
        mac.is_locally_administered()
            .then(|| LOCALLY_ADMINISTERED.to_owned())
    }

    /// Origen de la base de datos.
    #[must_use]
    pub const fn source(&self) -> &OuiSource {
        &self.source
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

/// `00-50-56   (hex)\t\tVMware, Inc.`
fn parse_ieee_line(line: &str) -> Option<([u8; 3], String)> {
    let (prefix, vendor) = line.split_once("(hex)")?;
    Some((parse_oui(prefix.trim())?, clean_vendor(vendor)?))
}

/// Wireshark `00:50:56\tVMware\tVMware, Inc.` o Nmap `005056 VMware`.
fn parse_prefix_line(line: &str) -> Option<([u8; 3], String)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (prefix, rest) = line.split_once(char::is_whitespace)?;
    // Wireshark incluye bloques más pequeños (MA-M/MA-S) con máscara: no son OUI de 24 bits.
    if prefix.contains('/') {
        return None;
    }
    // En `manuf` la última columna es el nombre completo; en Nmap, todo el resto.
    let vendor = rest.rsplit('\t').find(|col| !col.trim().is_empty())?;
    Some((parse_oui(prefix)?, clean_vendor(vendor)?))
}

fn parse_oui(text: &str) -> Option<[u8; 3]> {
    let hex: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

fn clean_vendor(text: &str) -> Option<String> {
    let vendor = text.trim();
    (!vendor.is_empty()).then(|| vendor.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddress {
        s.parse().unwrap()
    }

    const IEEE: &str = "\
OUI/MA-L                                                    Organization
company_id                                                  Organization
                                                            Address

00-50-56   (hex)\t\tVMware, Inc.
005056     (base 16)\t\tVMware, Inc.
\t\t\t\t3401 Hillview Avenue
\t\t\t\tPALO ALTO  CA  94304
\t\t\t\tUS

48-22-54   (hex)\t\tTP-Link Systems Inc
482254     (base 16)\t\tTP-Link Systems Inc
\t\t\t\tFACADE Street 10
";

    #[test]
    fn parsea_formato_ieee_sin_falsos_positivos() {
        let db = OuiDb::parse(OuiSource::Builtin, IEEE);
        assert_eq!(db.len(), 2, "solo las líneas «(hex)»");
        assert_eq!(
            db.lookup(mac("48:22:54:7f:08:58")).as_deref(),
            Some("TP-Link Systems Inc")
        );
    }

    #[test]
    fn parsea_formato_wireshark() {
        let manuf = "# comentario\n00:50:56\tVMware\tVMware, Inc.\n\
                     00:1B:C5:00:00:00/36\tConverging\tConverging Systems\n\
                     08:00:27\tPCSSystemtec\n";
        let db = OuiDb::parse(OuiSource::Builtin, manuf);
        assert_eq!(db.len(), 2);
        assert_eq!(
            db.lookup(mac("00:50:56:00:00:01")).as_deref(),
            Some("VMware, Inc.")
        );
        assert_eq!(
            db.lookup(mac("08:00:27:00:00:01")).as_deref(),
            Some("PCSSystemtec")
        );
    }

    #[test]
    fn parsea_formato_nmap() {
        let db = OuiDb::parse(
            OuiSource::Builtin,
            "005056 VMware\nB827EB Raspberry Pi Foundation\n",
        );
        assert_eq!(
            db.lookup(mac("b8:27:eb:12:34:56")).as_deref(),
            Some("Raspberry Pi Foundation")
        );
    }

    #[test]
    fn tabla_embebida_y_casos_especiales() {
        let db = OuiDb::builtin();
        assert_eq!(
            db.lookup(mac("00:0c:29:aa:bb:cc")).as_deref(),
            Some("VMware, Inc.")
        );
        assert_eq!(
            db.lookup(mac("52:54:00:12:34:56")).as_deref(),
            Some("QEMU/KVM (MAC virtual)")
        );
        assert_eq!(
            db.lookup(mac("46:91:80:68:7e:e4")).as_deref(),
            Some(LOCALLY_ADMINISTERED)
        );
        assert_eq!(db.lookup(mac("00:11:22:33:44:55")), None);
    }

    #[test]
    fn tabla_embebida_sin_duplicados() {
        assert_eq!(OuiDb::builtin().len(), BUILTIN.len());
    }

    #[test]
    fn archivo_explicito_invalido_es_error() {
        let err = OuiDb::locate(Some(Path::new("/no/existe/oui.txt"))).unwrap_err();
        assert!(matches!(err, NetHunterError::InvalidOuiDb { .. }));
    }

    #[test]
    fn sin_archivo_explicito_nunca_falla() {
        let db = OuiDb::locate(None).unwrap();
        assert!(!db.is_empty());
    }
}
