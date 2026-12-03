//! Control de velocidad: reparte las nuevas conexiones de forma uniforme en el tiempo.
//!
//! A diferencia de un *token bucket*, no permite ráfagas: con `--rate 1000` cada conexión
//! sale como pronto 1 ms después de la anterior, lo que protege a equipos frágiles
//! (impresoras, IoT, cortafuegos con tablas de estado pequeñas).

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

/// Limitador de velocidad compartible entre tareas (`Arc<RateLimiter>`).
#[derive(Debug)]
pub struct RateLimiter {
    period: Duration,
    next: Mutex<Instant>,
}

impl RateLimiter {
    /// Crea un limitador de `per_second` eventos por segundo (0 se trata como 1).
    #[must_use]
    pub fn new(per_second: u32) -> Self {
        Self {
            period: Duration::from_secs(1) / per_second.max(1),
            next: Mutex::new(Instant::now()),
        }
    }

    /// Intervalo mínimo entre dos eventos.
    #[must_use]
    pub const fn period(&self) -> Duration {
        self.period
    }

    /// Espera hasta el siguiente hueco disponible y lo consume.
    ///
    /// Es seguro cancelar el futuro; el hueco reservado simplemente se pierde.
    pub async fn acquire(&self) {
        let slot = {
            // El bloqueo nunca abarca un `await`; un envenenamiento no deja estado inválido.
            let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            let slot = (*next).max(Instant::now());
            *next = slot + self.period;
            slot
        };
        sleep_until(slot).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn espacia_las_adquisiciones() {
        let limiter = RateLimiter::new(10);
        let start = Instant::now();
        limiter.acquire().await;
        assert_eq!(start.elapsed(), Duration::ZERO, "la primera es inmediata");
        for _ in 0..10 {
            limiter.acquire().await;
        }
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn compartido_entre_tareas() {
        let limiter = std::sync::Arc::new(RateLimiter::new(100));
        let start = Instant::now();
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let limiter = std::sync::Arc::clone(&limiter);
                tokio::spawn(async move { limiter.acquire().await })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(start.elapsed(), Duration::from_millis(490));
    }

    #[test]
    fn velocidad_cero_equivale_a_uno() {
        assert_eq!(RateLimiter::new(0).period(), Duration::from_secs(1));
    }
}
