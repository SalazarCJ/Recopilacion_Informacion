//! Motor de informes (fase 7).
//!
//! Responsabilidad: presentar un [`ScanReport`] para personas y herramientas.
//!
//! - [`json`]: exportación JSON estable (incluye `schema_version`).
//! - [`html`]: informe autocontenido con resumen ejecutivo, dispositivos, hallazgos
//!   técnicos con evidencias y recomendaciones, e inventario de servicios.
//! - [`summary`]: resumen ejecutivo (también lo usan la CLI y la TUI).
//! - [`diff`]: comparación entre dos auditorías.

pub mod diff;
pub mod html;
pub mod summary;

use crate::core::model::ScanReport;

/// Exportación JSON.
pub mod json {
    use super::ScanReport;

    /// Serializa el informe en JSON legible.
    ///
    /// # Errors
    ///
    /// Solo si la serialización falla (no ocurre con tipos del modelo).
    pub fn render(report: &ScanReport) -> serde_json::Result<String> {
        serde_json::to_string_pretty(report)
    }
}

/// Formato de salida de un informe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// HTML autocontenido.
    Html,
    /// JSON.
    Json,
}

/// Genera el informe en el formato pedido.
///
/// # Errors
///
/// Error de serialización JSON.
pub fn render(
    report: &ScanReport,
    format: Format,
    audit_id: Option<i64>,
) -> serde_json::Result<String> {
    match format {
        Format::Html => Ok(html::render(report, audit_id)),
        Format::Json => json::render(report),
    }
}
