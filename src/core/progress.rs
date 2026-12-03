//! Progreso observable de una operación en curso.
//!
//! El motor actualiza contadores atómicos; la CLI y la TUI los leen periódicamente con
//! [`Progress::snapshot`] sin bloquear el escaneo.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use super::engine::Stage;

#[derive(Debug, Default)]
struct Inner {
    stage: AtomicU8,
    total: AtomicU64,
    done: AtomicU64,
    found: AtomicU64,
}

/// Manejador de progreso compartible (clonarlo es barato).
#[derive(Debug, Clone, Default)]
pub struct Progress(Arc<Inner>);

/// Fotografía del progreso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressSnapshot {
    /// Etapa en curso (`None` antes de empezar).
    pub stage: Option<Stage>,
    /// Unidades de trabajo de la etapa (hosts o sondas).
    pub total: u64,
    /// Unidades completadas.
    pub done: u64,
    /// Elementos encontrados en la etapa (hosts activos, puertos abiertos…).
    pub found: u64,
}

impl ProgressSnapshot {
    /// Porcentaje completado de la etapa (0–100).
    #[must_use]
    pub fn percent(&self) -> u8 {
        if self.total == 0 {
            return 0;
        }
        let pct = self.done.min(self.total) * 100 / self.total;
        u8::try_from(pct).unwrap_or(100)
    }
}

impl Progress {
    /// Crea un progreso vacío.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Comienza una etapa con `total` unidades de trabajo.
    pub fn start(&self, stage: Stage, total: u64) {
        self.0.done.store(0, Ordering::Relaxed);
        self.0.found.store(0, Ordering::Relaxed);
        self.0.total.store(total, Ordering::Relaxed);
        self.0.stage.store(stage.index() + 1, Ordering::Relaxed);
    }

    /// Marca `n` unidades como completadas.
    pub fn advance(&self, n: u64) {
        self.0.done.fetch_add(n, Ordering::Relaxed);
    }

    /// Registra un hallazgo (host activo, puerto abierto…).
    pub fn found(&self) {
        self.0.found.fetch_add(1, Ordering::Relaxed);
    }

    /// Lee el estado actual.
    #[must_use]
    pub fn snapshot(&self) -> ProgressSnapshot {
        let stage = self.0.stage.load(Ordering::Relaxed);
        ProgressSnapshot {
            stage: stage.checked_sub(1).and_then(Stage::from_index),
            total: self.0.total.load(Ordering::Relaxed),
            done: self.0.done.load(Ordering::Relaxed),
            found: self.0.found.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciclo_de_vida() {
        let progress = Progress::new();
        assert_eq!(progress.snapshot().stage, None);
        progress.start(Stage::PortScan, 200);
        let clone = progress.clone();
        clone.advance(50);
        clone.found();
        let snap = progress.snapshot();
        assert_eq!(snap.stage, Some(Stage::PortScan));
        assert_eq!((snap.done, snap.found, snap.percent()), (50, 1, 25));

        progress.start(Stage::ServiceDetection, 4);
        let snap = progress.snapshot();
        assert_eq!((snap.done, snap.found, snap.total), (0, 0, 4));
    }

    #[test]
    fn porcentaje_sin_total_y_desbordado() {
        let snap = ProgressSnapshot {
            stage: None,
            total: 0,
            done: 5,
            found: 0,
        };
        assert_eq!(snap.percent(), 0);
        let snap = ProgressSnapshot {
            total: 10,
            done: 20,
            ..snap
        };
        assert_eq!(snap.percent(), 100);
    }
}
