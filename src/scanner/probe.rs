//! Sonda TCP connect: la primitiva de red común al descubrimiento y al escaneo.
//!
//! Abre una conexión TCP completa y la cierra de inmediato (FIN ordenado). No envía datos,
//! no necesita privilegios y no puede generar paquetes malformados.

use std::io;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

/// Resultado de una sonda.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// La conexión se completó: el puerto está abierto.
    Open {
        /// Tiempo hasta completar la conexión.
        rtt: Duration,
    },
    /// El host respondió con RST: está activo y el puerto cerrado.
    Refused {
        /// Tiempo hasta recibir el rechazo.
        rtt: Duration,
    },
    /// Sin respuesta dentro del timeout (filtrado o host ausente).
    Timeout,
    /// El sistema informa de que el host o la red no son alcanzables (p. ej. sin respuesta ARP).
    Unreachable,
    /// Error local que impide concluir (p. ej. límite de descriptores de archivo).
    Error(io::ErrorKind),
}

impl ProbeOutcome {
    /// Indica si la respuesta demuestra que el host está activo.
    #[must_use]
    pub const fn proves_host_up(self) -> bool {
        matches!(self, Self::Open { .. } | Self::Refused { .. })
    }
}

/// Intenta una conexión TCP a `addr` con el `limit` de tiempo indicado.
///
/// Cancelar el futuro aborta la conexión en curso.
pub async fn tcp_probe(addr: SocketAddrV4, limit: Duration) -> ProbeOutcome {
    let started = Instant::now();
    match timeout(limit, TcpStream::connect(addr)).await {
        Err(_) => ProbeOutcome::Timeout,
        Ok(Ok(stream)) => {
            let rtt = started.elapsed();
            drop(stream);
            ProbeOutcome::Open { rtt }
        }
        Ok(Err(err)) => classify(&err, started.elapsed()),
    }
}

/// Clasifica un error de `connect`.
#[must_use]
pub fn classify(err: &io::Error, rtt: Duration) -> ProbeOutcome {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => ProbeOutcome::Refused { rtt },
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            ProbeOutcome::Unreachable
        }
        io::ErrorKind::TimedOut => ProbeOutcome::Timeout,
        kind => ProbeOutcome::Error(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    const LIMIT: Duration = Duration::from_secs(2);

    async fn local_listener() -> (TcpListener, SocketAddrV4) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    #[tokio::test]
    async fn puerto_abierto() {
        let (_listener, addr) = local_listener().await;
        let outcome = tcp_probe(addr, LIMIT).await;
        assert!(matches!(outcome, ProbeOutcome::Open { .. }), "{outcome:?}");
        assert!(outcome.proves_host_up());
    }

    #[tokio::test]
    async fn puerto_cerrado() {
        let (listener, addr) = local_listener().await;
        drop(listener);
        let outcome = tcp_probe(addr, LIMIT).await;
        assert!(
            matches!(outcome, ProbeOutcome::Refused { .. }),
            "{outcome:?}"
        );
        assert!(outcome.proves_host_up());
    }

    #[test]
    fn clasificacion_de_errores() {
        let rtt = Duration::from_millis(1);
        let of = |kind| classify(&io::Error::from(kind), rtt);
        assert_eq!(
            of(io::ErrorKind::ConnectionRefused),
            ProbeOutcome::Refused { rtt }
        );
        assert_eq!(
            of(io::ErrorKind::HostUnreachable),
            ProbeOutcome::Unreachable
        );
        assert_eq!(
            of(io::ErrorKind::NetworkUnreachable),
            ProbeOutcome::Unreachable
        );
        assert_eq!(of(io::ErrorKind::TimedOut), ProbeOutcome::Timeout);
        let other = of(io::ErrorKind::OutOfMemory);
        assert_eq!(other, ProbeOutcome::Error(io::ErrorKind::OutOfMemory));
        assert!(!other.proves_host_up());
        assert!(!ProbeOutcome::Timeout.proves_host_up());
    }
}
