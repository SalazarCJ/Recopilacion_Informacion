//! Parámetros de ejecución del escaneo y sus límites de seguridad.

use std::time::Duration;

use serde::{Serialize, Serializer};

use super::error::{NetHunterError, Result};

/// Concurrencia por defecto (conexiones simultáneas).
pub const DEFAULT_CONCURRENCY: usize = 200;
/// Concurrencia máxima admitida.
pub const MAX_CONCURRENCY: usize = 2_048;
/// Timeout por defecto de cada sonda, en milisegundos.
pub const DEFAULT_TIMEOUT_MS: u64 = 1_500;
/// Timeout mínimo admitido, en milisegundos.
pub const MIN_TIMEOUT_MS: u64 = 50;
/// Timeout máximo admitido, en milisegundos.
pub const MAX_TIMEOUT_MS: u64 = 60_000;
/// Velocidad por defecto (nuevas conexiones por segundo).
pub const DEFAULT_RATE: u32 = 1_000;
/// Velocidad máxima admitida (nuevas conexiones por segundo).
pub const MAX_RATE: u32 = 20_000;
/// Hosts por defecto que puede abarcar una operación (equivale a un /20).
pub const DEFAULT_MAX_HOSTS: u32 = 4_096;
/// Límite absoluto de hosts por operación (equivale a un /16).
pub const HARD_MAX_HOSTS: u32 = 65_536;

/// Configuración validada de un escaneo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanConfig {
    concurrency: usize,
    #[serde(rename = "timeout_ms", serialize_with = "serialize_millis")]
    timeout: Duration,
    rate_per_sec: u32,
    max_hosts: u32,
}

impl ScanConfig {
    /// Crea una configuración comprobando todos los límites.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidConfig`] si algún valor queda fuera de rango.
    pub fn new(
        concurrency: usize,
        timeout_ms: u64,
        rate_per_sec: u32,
        max_hosts: u32,
    ) -> Result<Self> {
        check_range("--concurrency", concurrency, 1, MAX_CONCURRENCY)?;
        check_range("--timeout-ms", timeout_ms, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)?;
        check_range("--rate", rate_per_sec, 1, MAX_RATE)?;
        check_range("--max-hosts", max_hosts, 1, HARD_MAX_HOSTS)?;
        Ok(Self {
            concurrency,
            timeout: Duration::from_millis(timeout_ms),
            rate_per_sec,
            max_hosts,
        })
    }

    /// Número máximo de sondas simultáneas.
    #[must_use]
    pub const fn concurrency(&self) -> usize {
        self.concurrency
    }

    /// Timeout de cada sonda.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Máximo de nuevas conexiones por segundo.
    #[must_use]
    pub const fn rate_per_sec(&self) -> u32 {
        self.rate_per_sec
    }

    /// Máximo de hosts que puede abarcar la operación.
    #[must_use]
    pub const fn max_hosts(&self) -> u32 {
        self.max_hosts
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            rate_per_sec: DEFAULT_RATE,
            max_hosts: DEFAULT_MAX_HOSTS,
        }
    }
}

fn check_range<T: PartialOrd + std::fmt::Display>(
    name: &str,
    value: T,
    min: T,
    max: T,
) -> Result<()> {
    if value < min || value > max {
        return Err(NetHunterError::InvalidConfig(format!(
            "{name} debe estar entre {min} y {max} (recibido: {value})"
        )));
    }
    Ok(())
}

fn serialize_millis<S: Serializer>(
    value: &Duration,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_u128(value.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valores_por_defecto_son_validos() {
        let d = ScanConfig::default();
        let validada = ScanConfig::new(
            d.concurrency(),
            DEFAULT_TIMEOUT_MS,
            d.rate_per_sec(),
            d.max_hosts(),
        )
        .unwrap();
        assert_eq!(validada, d);
    }

    #[test]
    fn rechaza_valores_fuera_de_rango() {
        assert!(ScanConfig::new(0, 1_000, 100, 10).is_err());
        assert!(ScanConfig::new(MAX_CONCURRENCY + 1, 1_000, 100, 10).is_err());
        assert!(ScanConfig::new(10, MIN_TIMEOUT_MS - 1, 100, 10).is_err());
        assert!(ScanConfig::new(10, MAX_TIMEOUT_MS + 1, 100, 10).is_err());
        assert!(ScanConfig::new(10, 1_000, 0, 10).is_err());
        assert!(ScanConfig::new(10, 1_000, MAX_RATE + 1, 10).is_err());
        assert!(ScanConfig::new(10, 1_000, 100, HARD_MAX_HOSTS + 1).is_err());
    }

    #[test]
    fn mensaje_indica_el_parametro() {
        let err = ScanConfig::new(10, 1_000, 0, 10).unwrap_err();
        assert!(err.to_string().contains("--rate"));
    }

    #[test]
    fn serializa_timeout_en_milisegundos() {
        let json = serde_json::to_value(ScanConfig::default()).unwrap();
        assert_eq!(json["timeout_ms"], 1_500);
    }
}
