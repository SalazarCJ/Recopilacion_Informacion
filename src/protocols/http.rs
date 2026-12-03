//! Cliente HTTP/1.1 mínimo y controlado.
//!
//! Se usa en lugar de un cliente completo (p. ej. `reqwest`) porque NetHunter necesita
//! controlar exactamente qué se envía (una única petición `GET`, sin redirecciones ni
//! reintentos), aplicar los mismos límites de tiempo y tamaño que al resto de sondas y
//! funcionar sobre el flujo TLS de inspección que acepta cualquier certificado.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use super::io::{read_limited, sanitize, write_all};
use crate::core::model::{HttpHeader, HttpInfo};

/// Cabeceras que se conservan como máximo.
const MAX_HEADERS: usize = 64;
/// Longitud máxima de un valor de cabecera conservado.
const MAX_HEADER_VALUE: usize = 256;

/// Respuesta HTTP parseada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    /// Código de estado.
    pub status: u16,
    /// Cabeceras (nombre en minúsculas, valor saneado).
    pub headers: Vec<HttpHeader>,
    /// Cuerpo recibido (posiblemente truncado).
    pub body: Vec<u8>,
}

impl RawResponse {
    /// Valor de una cabecera.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// Convierte la respuesta en [`HttpInfo`] para el informe.
    #[must_use]
    pub fn into_info(self, tls: bool) -> HttpInfo {
        let title = extract_title(&self.body);
        HttpInfo {
            tls,
            status: self.status,
            headers: self.headers,
            title,
        }
    }
}

/// Construye una petición `GET` mínima.
#[must_use]
pub fn build_request(host: &str, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetHunter/{} (auditoría autorizada)\r\n\
         Accept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}

/// Envía una petición `GET` y parsea la respuesta.
pub async fn fetch<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
    limit: Duration,
) -> Option<RawResponse> {
    write_all(stream, &build_request(host, path), limit)
        .await
        .ok()?;
    let data = read_limited(stream, 32 * 1024, limit, Duration::from_millis(400)).await;
    parse_response(&data)
}

/// Parsea una respuesta HTTP/1.x (cabeceras completas; el cuerpo puede estar truncado).
#[must_use]
pub fn parse_response(data: &[u8]) -> Option<RawResponse> {
    let head_end = find(data, b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| find(data, b"\n\n").map(|i| (i, i + 2)));
    let (head, body) = match head_end {
        Some((end, start)) => (&data[..end], data[start..].to_vec()),
        None => (data, Vec::new()),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .take(MAX_HEADERS)
        .map(|(name, value)| HttpHeader {
            name: name.trim().to_ascii_lowercase(),
            value: sanitize(value.trim().as_bytes(), MAX_HEADER_VALUE),
        })
        .collect();
    Some(RawResponse {
        status,
        headers,
        body,
    })
}

/// Título HTML de la página, saneado.
#[must_use]
pub fn extract_title(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title")?;
    let title = sanitize(text.get(open_end..close)?.trim().as_bytes(), 120);
    (!title.is_empty()).then_some(title)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\
        Content-Type: text/html\r\nX-Frame-Options: DENY\r\n\r\n\
        <html><head><TITLE> Panel\x1b de control </TITLE></head></html>";

    #[test]
    fn parsea_respuesta_completa() {
        let resp = parse_response(RESPONSE).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("server"), Some("nginx/1.18.0 (Ubuntu)"));
        assert_eq!(resp.header("X-FRAME-OPTIONS"), Some("DENY"));
        let info = resp.into_info(true);
        assert_eq!(info.title.as_deref(), Some("Panel. de control"));
        assert!(info.tls);
    }

    #[test]
    fn rechaza_lo_que_no_es_http() {
        assert!(parse_response(b"SSH-2.0-OpenSSH_9.6\r\n").is_none());
        assert!(parse_response(b"").is_none());
        assert!(parse_response(b"HTTP/1.1 abc\r\n\r\n").is_none());
    }

    #[test]
    fn cabeceras_sin_cuerpo_y_saltos_unix() {
        let resp = parse_response(b"HTTP/1.0 302 Found\nLocation: /login\n\n").unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.header("location"), Some("/login"));
    }

    #[test]
    fn limita_cabeceras() {
        let mut data = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..500 {
            data.extend_from_slice(format!("X-H{i}: {}\r\n", "v".repeat(1000)).as_bytes());
        }
        data.extend_from_slice(b"\r\n");
        let resp = parse_response(&data).unwrap();
        assert_eq!(resp.headers.len(), MAX_HEADERS);
        assert!(resp.headers[0].value.chars().count() <= MAX_HEADER_VALUE + 1);
    }

    #[test]
    fn peticion_minima() {
        let req = String::from_utf8(build_request("10.0.0.1", "/")).unwrap();
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n"));
        assert!(req.ends_with("Connection: close\r\n\r\n"));
    }
}
