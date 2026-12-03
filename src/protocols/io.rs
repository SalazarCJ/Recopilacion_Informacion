//! E/S de red acotada: conexiones con timeout, lecturas limitadas en bytes y tiempo, y
//! saneado de texto recibido.
//!
//! Todo lo que llega de la red se trata como hostil: nunca se lee más de lo indicado y
//! el texto se sanea antes de mostrarlo o guardarlo.

use std::io;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

/// Tamaño máximo de lectura por defecto (bytes).
pub const DEFAULT_READ_LIMIT: usize = 16 * 1024;

/// Abre una conexión TCP con timeout.
///
/// # Errors
///
/// Error de E/S o [`io::ErrorKind::TimedOut`].
pub async fn connect(addr: SocketAddrV4, limit: Duration) -> io::Result<TcpStream> {
    let stream = timeout(limit, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Escribe todo `data` con timeout.
///
/// # Errors
///
/// Error de E/S o [`io::ErrorKind::TimedOut`].
pub async fn write_all<S: AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
    limit: Duration,
) -> io::Result<()> {
    timeout(limit, async {
        stream.write_all(data).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// Lee como mucho `max` bytes.
///
/// Espera hasta `wait` a que llegue el primer dato; después, solo `idle` entre fragmentos.
/// Termina también con EOF o error. Nunca falla: devuelve lo leído.
pub async fn read_limited<S: AsyncRead + Unpin>(
    stream: &mut S,
    max: usize,
    wait: Duration,
    idle: Duration,
) -> Vec<u8> {
    let deadline = Instant::now() + wait;
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    while data.len() < max {
        let next = if data.is_empty() {
            deadline
        } else {
            (Instant::now() + idle).min(deadline)
        };
        let room = (max - data.len()).min(chunk.len());
        match timeout_at(next, stream.read(&mut chunk[..room])).await {
            Ok(Ok(n)) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    data
}

/// Convierte bytes recibidos en texto imprimible de una línea, como mucho `max`
/// caracteres: los saltos de línea se representan como `⏎` y el resto de caracteres de
/// control o no ASCII se sustituyen por `.`.
#[must_use]
pub fn sanitize(bytes: &[u8], max: usize) -> String {
    let mut text = String::with_capacity(max.min(bytes.len()));
    let mut count = 0;
    let mut last_newline = false;
    for &byte in bytes {
        if count >= max {
            text.push('…');
            break;
        }
        let ch = match byte {
            b'\r' => continue,
            b'\n' if last_newline => continue,
            b'\n' => '⏎',
            b'\t' => ' ',
            0x20..=0x7e => char::from(byte),
            _ => '.',
        };
        last_newline = byte == b'\n';
        text.push(ch);
        count += 1;
    }
    text.trim_end_matches('⏎').trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn sanea_y_trunca() {
        assert_eq!(
            sanitize(b"SSH-2.0-OpenSSH_9.6\r\n", 100),
            "SSH-2.0-OpenSSH_9.6"
        );
        assert_eq!(sanitize(b"a\x00b\x1b[31mc", 100), "a.b.[31mc");
        assert_eq!(
            sanitize(b"220 hola\r\n\r\n250 ok\r\n", 100),
            "220 hola⏎250 ok"
        );
        assert_eq!(sanitize("ñ".as_bytes(), 100), "..");
        assert_eq!(sanitize(b"abcdef", 3), "abc…");
        assert_eq!(sanitize(b"", 3), "");
    }

    #[tokio::test]
    async fn lectura_limitada_en_bytes() {
        let (mut client, mut server) = duplex(64);
        tokio::spawn(async move {
            let _ = server.write_all(&[b'x'; 10_000]).await;
        });
        let data = read_limited(
            &mut client,
            100,
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(data.len(), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn lectura_limitada_en_tiempo() {
        let (mut client, _server) = duplex(64);
        let start = Instant::now();
        let data = read_limited(
            &mut client,
            100,
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await;
        assert!(data.is_empty());
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }
}
