//! Análisis DNS básico sobre TCP: versión expuesta y recursión abierta.
//!
//! Dos consultas, cada una en su propia conexión:
//!
//! 1. `version.bind` (clase CHAOS, tipo TXT): muchos servidores revelan software y versión.
//! 2. `example.com` (tipo A) con recursión solicitada: si el servidor la resuelve, actúa
//!    como resolvedor recursivo. `example.com` está reservado por IANA para documentación.

use std::net::SocketAddrV4;
use std::time::Duration;

use super::io::{connect, read_limited, sanitize, write_all};
use crate::core::model::DnsInfo;
use crate::core::throttle::RateLimiter;

const TYPE_A: u16 = 1;
const TYPE_TXT: u16 = 16;
const CLASS_IN: u16 = 1;
const CLASS_CH: u16 = 3;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_QR: u16 = 0x8000;

/// Construye una consulta DNS con el prefijo de longitud de TCP.
#[must_use]
pub fn build_query(id: u16, name: &str, qtype: u16, qclass: u16, recursion: bool) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&(if recursion { FLAG_RD } else { 0 }).to_be_bytes());
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 pregunta
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let bytes = &label.as_bytes()[..label.len().min(63)];
        msg.push(u8::try_from(bytes.len()).unwrap_or(63));
        msg.extend_from_slice(bytes);
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&qclass.to_be_bytes());
    let mut framed = u16::try_from(msg.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(&msg);
    framed
}

/// Respuesta DNS parseada (lo que interesa al análisis).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsReply {
    /// Identificador.
    pub id: u16,
    /// Flags de cabecera.
    pub flags: u16,
    /// Número de respuestas.
    pub answers: u16,
    /// Primera cadena TXT de la sección de respuestas.
    pub first_txt: Option<String>,
}

impl DnsReply {
    /// Código de respuesta (0 = NOERROR).
    #[must_use]
    pub const fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }
}

/// Parsea una respuesta DNS recibida por TCP (con prefijo de longitud).
#[must_use]
pub fn parse_reply(data: &[u8]) -> Option<DnsReply> {
    let declared = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
    let msg = data.get(2..2 + declared.min(data.len() - 2))?;
    let header = msg.get(..12)?;
    let be = |i: usize| u16::from_be_bytes([header[i], header[i + 1]]);
    let (id, flags, questions, answers) = (be(0), be(2), be(4), be(6));
    if flags & FLAG_QR == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at)? + 4;
    }
    let mut first_txt = None;
    for _ in 0..answers {
        at = skip_name(msg, at)?;
        let rtype = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
        let rdlen = usize::from(u16::from_be_bytes([*msg.get(at + 8)?, *msg.get(at + 9)?]));
        let rdata = msg.get(at + 10..at + 10 + rdlen)?;
        if rtype == TYPE_TXT && first_txt.is_none() {
            let len = usize::from(*rdata.first()?);
            first_txt = rdata.get(1..=len).map(|txt| sanitize(txt, 120));
        }
        at += 10 + rdlen;
    }
    Some(DnsReply {
        id,
        flags,
        answers,
        first_txt,
    })
}

/// Salta un nombre (etiquetas o puntero de compresión) y devuelve la posición siguiente.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *msg.get(at)?;
        match len {
            0 => return Some(at + 1),
            l if l & 0xC0 == 0xC0 => return Some(at + 2),
            l => at += 1 + usize::from(l),
        }
    }
    None
}

/// Ejecuta ambas consultas. `None` si el servidor no respondió como DNS.
pub async fn analyze(
    addr: SocketAddrV4,
    limit: Duration,
    limiter: &RateLimiter,
) -> Option<DnsInfo> {
    limiter.acquire().await;
    let version = query(
        addr,
        &build_query(0x4e48, "version.bind", TYPE_TXT, CLASS_CH, false),
        limit,
    )
    .await;
    limiter.acquire().await;
    let recursive = query(
        addr,
        &build_query(0x4e49, "example.com", TYPE_A, CLASS_IN, true),
        limit,
    )
    .await;
    if version.is_none() && recursive.is_none() {
        return None;
    }
    Some(DnsInfo {
        version_bind: version
            .filter(|r| r.rcode() == 0)
            .and_then(|r| r.first_txt)
            .filter(|v| !v.is_empty()),
        recursion_available: recursive.as_ref().is_some_and(|r| r.flags & FLAG_RA != 0),
        recursive_answer: recursive
            .is_some_and(|r| r.rcode() == 0 && r.answers > 0 && r.flags & FLAG_RA != 0),
    })
}

async fn query(addr: SocketAddrV4, request: &[u8], limit: Duration) -> Option<DnsReply> {
    let mut stream = connect(addr, limit).await.ok()?;
    write_all(&mut stream, request, limit).await.ok()?;
    let data = read_limited(&mut stream, 4096, limit, Duration::from_millis(300)).await;
    parse_reply(&data).filter(|reply| reply.id == u16::from_be_bytes([request[2], request[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Respuesta a `version.bind` con TXT «9.18.1» y puntero de compresión.
    fn version_reply() -> Vec<u8> {
        let query = build_query(0x4e48, "version.bind", TYPE_TXT, CLASS_CH, false);
        let mut msg = query[2..].to_vec();
        msg[2] = 0x84; // QR + AA
        msg[3] = 0x00;
        msg[7] = 1; // 1 respuesta
        msg.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 3, 0, 0, 0, 0, 0, 7, 6]);
        msg.extend_from_slice(b"9.18.1");
        let mut framed = u16::try_from(msg.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        framed
    }

    #[test]
    fn consulta_bien_formada() {
        let q = build_query(7, "example.com", TYPE_A, CLASS_IN, true);
        assert_eq!(usize::from(u16::from_be_bytes([q[0], q[1]])), q.len() - 2);
        assert_eq!(&q[2..4], &[0, 7]);
        assert_eq!(&q[4..6], &[0x01, 0x00], "RD");
        assert_eq!(&q[14..27], b"\x07example\x03com\x00");
    }

    #[test]
    fn parsea_version_bind() {
        let reply = parse_reply(&version_reply()).unwrap();
        assert_eq!(reply.id, 0x4e48);
        assert_eq!(reply.rcode(), 0);
        assert_eq!(reply.first_txt.as_deref(), Some("9.18.1"));
    }

    #[test]
    fn rechaza_basura_y_consultas() {
        assert!(parse_reply(&[]).is_none());
        assert!(parse_reply(&[0, 3, 1, 2, 3]).is_none());
        let query = build_query(1, "a.b", TYPE_A, CLASS_IN, true);
        assert!(
            parse_reply(&query).is_none(),
            "una consulta no es una respuesta"
        );
        // Bucle de punteros/etiquetas infinito: no debe colgarse.
        let mut evil = vec![0, 20, 0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        evil.extend_from_slice(&[1, b'a', 1, b'a', 1, b'a', 1, b'a']);
        assert!(parse_reply(&evil).is_none());
    }
}
