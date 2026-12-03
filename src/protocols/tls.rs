//! Análisis TLS: versiones aceptadas, suite negociada y certificado.
//!
//! - TLS 1.0, 1.1 y 1.2: un *ClientHello* mínimo construido a mano por versión. Se lee la
//!   respuesta (ServerHello y, en ≤1.2, el certificado, que viaja en claro) y se cierra la
//!   conexión sin completar el handshake. Así se detectan versiones obsoletas que rustls
//!   no implementa.
//! - TLS 1.3: handshake real con rustls limitado a 1.3.
//!
//! Son, en total, cuatro conexiones por servicio.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::time::Duration;

use chrono::{DateTime, Utc};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;

use super::io::{connect, read_limited, write_all};
use super::tls_client::{connect_tls, inspection_config};
use crate::core::model::{CertificateInfo, TlsInfo, TlsVersion, TlsVersionSupport};
use crate::core::throttle::RateLimiter;

/// Suites ofrecidas en el *ClientHello* (código IANA, nombre).
pub const CIPHER_SUITES: &[(u16, &str)] = &[
    (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
];

/// Pseudo-suite que indica soporte de renegociación segura (RFC 5746).
const SCSV_RENEGOTIATION: u16 = 0x00ff;

/// Indica si una suite se considera débil (RC4, 3DES, NULL, EXPORT, MD5).
#[must_use]
pub fn is_weak_cipher(name: &str) -> bool {
    ["RC4", "3DES", "NULL", "EXPORT", "MD5", "_DES_"]
        .iter()
        .any(|marker| name.contains(marker))
}

const fn wire_version(version: TlsVersion) -> u16 {
    match version {
        TlsVersion::Tls10 => 0x0301,
        TlsVersion::Tls11 => 0x0302,
        TlsVersion::Tls12 => 0x0303,
        TlsVersion::Tls13 => 0x0304,
    }
}

/// Construye un *ClientHello* para `version` (1.0–1.2).
///
/// El valor aleatorio no necesita calidad criptográfica: el handshake nunca se completa.
#[must_use]
pub fn client_hello(version: TlsVersion, random: [u8; 32]) -> Vec<u8> {
    let wire = wire_version(version);
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&wire.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0); // sin session id

    let suites: Vec<u16> = CIPHER_SUITES
        .iter()
        .map(|(code, _)| *code)
        .chain([SCSV_RENEGOTIATION])
        .collect();
    push_u16(&mut body, suites.len() * 2);
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compresión: solo null

    let mut ext = Vec::new();
    // supported_groups: x25519, secp256r1, secp384r1
    push_extension(
        &mut ext,
        0x000a,
        &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    // ec_point_formats: uncompressed
    push_extension(&mut ext, 0x000b, &[1, 0]);
    if wire >= 0x0303 {
        // signature_algorithms: RSA PKCS#1, ECDSA y RSA-PSS con SHA-2, más SHA-1 heredado.
        let algorithms: [u16; 10] = [
            0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0201, 0x0203,
        ];
        let mut data = Vec::new();
        push_u16(&mut data, algorithms.len() * 2);
        for alg in algorithms {
            data.extend_from_slice(&alg.to_be_bytes());
        }
        push_extension(&mut ext, 0x000d, &data);
    }
    push_u16(&mut body, ext.len());
    body.extend_from_slice(&ext);

    let mut handshake = vec![0x01];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);

    // Capa de registro con versión 1.0 por compatibilidad con servidores antiguos.
    let mut record = vec![0x16, 0x03, 0x01];
    push_u16(&mut record, handshake.len());
    record.extend_from_slice(&handshake);
    record
}

/// Respuesta del servidor a un *ClientHello*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerReply {
    /// ServerHello con la versión y suite elegidas y, si llegó, el certificado.
    Hello {
        /// Versión elegida (formato de red).
        version: u16,
        /// Suite elegida.
        cipher: u16,
        /// Primer certificado de la cadena (DER).
        certificate: Option<Vec<u8>>,
    },
    /// Alerta TLS (rechazo).
    Alert {
        /// Código de la alerta (p. ej. 70 = protocol_version, 40 = handshake_failure).
        description: u8,
    },
}

/// Parsea los registros TLS recibidos tras un *ClientHello*.
#[must_use]
pub fn parse_server_reply(data: &[u8]) -> Option<ServerReply> {
    let mut handshake = Vec::new();
    let mut rest = data;
    while rest.len() >= 5 {
        let (kind, len) = (rest[0], usize::from(u16::from_be_bytes([rest[3], rest[4]])));
        let fragment = &rest[5..(5 + len).min(rest.len())];
        match kind {
            0x15 if handshake.is_empty() => {
                return Some(ServerReply::Alert {
                    description: *fragment.get(1)?,
                });
            }
            0x16 => handshake.extend_from_slice(fragment),
            _ => break,
        }
        rest = &rest[(5 + len).min(rest.len())..];
    }
    parse_handshake_messages(&handshake)
}

fn parse_handshake_messages(mut data: &[u8]) -> Option<ServerReply> {
    let mut hello: Option<(u16, u16)> = None;
    let mut certificate = None;
    while data.len() >= 4 {
        let kind = data[0];
        let len = read_u24(&data[1..4]);
        let Some(body) = data.get(4..4 + len) else {
            break;
        };
        match kind {
            2 => {
                let version = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
                let session_len = usize::from(*body.get(34)?);
                let at = 35 + session_len;
                let cipher = u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]);
                hello = Some((version, cipher));
            }
            11 => {
                // lista (u24) → certificado (u24) → DER
                let first_len = read_u24(body.get(3..6)?);
                certificate = body.get(6..6 + first_len).map(<[u8]>::to_vec);
            }
            14 => break, // ServerHelloDone
            _ => {}
        }
        data = &data[4 + len..];
    }
    let (version, cipher) = hello?;
    Some(ServerReply::Hello {
        version,
        cipher,
        certificate,
    })
}

/// Nombre de una suite ofrecida.
#[must_use]
pub fn cipher_name(code: u16) -> String {
    CIPHER_SUITES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or_else(|| format!("0x{code:04x}"), |(_, name)| (*name).to_owned())
}

/// Parsea un certificado X.509 (DER).
#[must_use]
pub fn parse_certificate(der: &[u8]) -> Option<CertificateInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let validity = cert.validity();
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some((*dns).to_owned()),
                    GeneralName::IPAddress(bytes) => ip_from_bytes(bytes).map(|ip| ip.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let key_bits = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(key)) => u32::try_from(key.key_size()).ok(),
        Ok(PublicKey::EC(point)) => u32::try_from(point.key_size()).ok(),
        _ => None,
    }
    .filter(|bits| *bits > 0);
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    Some(CertificateInfo {
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        subject,
        issuer,
        sans,
        serial: cert.raw_serial_as_string(),
        not_before: timestamp(validity.not_before.timestamp())?,
        not_after: timestamp(validity.not_after.timestamp())?,
        signature_algorithm: oid_name(&cert.signature_algorithm.algorithm.to_id_string()),
        key_algorithm: oid_name(&key_oid),
        key_bits,
    })
}

fn timestamp(secs: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(secs, 0)
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let array: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(array)))
        }
        _ => None,
    }
}

/// Nombre legible de los OID de algoritmos habituales.
#[must_use]
pub fn oid_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        other => other,
    }
    .to_owned()
}

/// Ejecuta el análisis TLS completo de un servicio. `None` si no se pudo concluir nada.
pub async fn analyze(
    addr: SocketAddrV4,
    limit: Duration,
    limiter: &RateLimiter,
) -> Option<TlsInfo> {
    let mut versions = Vec::with_capacity(4);
    let mut certificate_der = None;
    for version in [TlsVersion::Tls10, TlsVersion::Tls11, TlsVersion::Tls12] {
        limiter.acquire().await;
        let reply = legacy_probe(addr, version, limit).await;
        let support = match reply {
            Ok(Some(ServerReply::Hello {
                version: chosen,
                cipher,
                certificate,
            })) => {
                if certificate_der.is_none() || version == TlsVersion::Tls12 {
                    certificate_der = certificate.or(certificate_der);
                }
                let accepted = chosen == wire_version(version);
                TlsVersionSupport {
                    version,
                    supported: Some(accepted),
                    cipher: accepted.then(|| cipher_name(cipher)),
                }
            }
            Ok(Some(ServerReply::Alert { .. }) | None) => rejected(version),
            Err(_) => inconclusive(version),
        };
        versions.push(support);
    }

    limiter.acquire().await;
    let tls13 = match inspection_config(&[&rustls::version::TLS13], &[]) {
        Ok(config) => match connect_tls(addr, config, limit).await {
            Ok(session) => {
                certificate_der = certificate_der.or(session.certificate);
                TlsVersionSupport {
                    version: TlsVersion::Tls13,
                    supported: Some(true),
                    cipher: session.cipher,
                }
            }
            Err(err) if is_handshake_rejection(&err) => rejected(TlsVersion::Tls13),
            Err(_) => inconclusive(TlsVersion::Tls13),
        },
        Err(_) => inconclusive(TlsVersion::Tls13),
    };
    versions.push(tls13);

    if versions.iter().all(|v| v.supported != Some(true)) {
        return None;
    }
    Some(TlsInfo {
        versions,
        certificate: certificate_der.as_deref().and_then(parse_certificate),
    })
}

/// Indica si el puerto habla TLS/SSL: cualquier registro de handshake o alerta en respuesta
/// a un *ClientHello* de TLS 1.0 lo demuestra (incluso si el servidor rechaza la versión).
pub async fn speaks_tls(addr: SocketAddrV4, limit: Duration) -> bool {
    let Ok(mut stream) = connect(addr, limit).await else {
        return false;
    };
    let hello = client_hello(TlsVersion::Tls10, pseudo_random());
    if write_all(&mut stream, &hello, limit).await.is_err() {
        return false;
    }
    let data = read_limited(&mut stream, 16, limit, Duration::from_millis(200)).await;
    matches!(data.as_slice(), [0x15 | 0x16, 0x03, ..])
}

/// Envía un *ClientHello* y lee la respuesta. `Ok(None)` si el servidor cerró sin responder.
async fn legacy_probe(
    addr: SocketAddrV4,
    version: TlsVersion,
    limit: Duration,
) -> io::Result<Option<ServerReply>> {
    let mut stream = connect(addr, limit).await?;
    write_all(&mut stream, &client_hello(version, pseudo_random()), limit).await?;
    let data = read_limited(&mut stream, 32 * 1024, limit, Duration::from_millis(400)).await;
    Ok(parse_server_reply(&data))
}

fn is_handshake_rejection(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    )
}

const fn rejected(version: TlsVersion) -> TlsVersionSupport {
    TlsVersionSupport {
        version,
        supported: Some(false),
        cipher: None,
    }
}

const fn inconclusive(version: TlsVersion) -> TlsVersionSupport {
    TlsVersionSupport {
        version,
        supported: None,
        cipher: None,
    }
}

/// Bytes no repetidos entre llamadas (no criptográficos: el handshake no se completa).
fn pseudo_random() -> [u8; 32] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut state = (nanos as u64) ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(8) {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    out
}

fn push_u16(buf: &mut Vec<u8>, value: usize) {
    buf.extend_from_slice(&u16::try_from(value).unwrap_or(u16::MAX).to_be_bytes());
}

fn push_u24(buf: &mut Vec<u8>, value: usize) {
    let bytes = u32::try_from(value).unwrap_or(0x00FF_FFFF).to_be_bytes();
    buf.extend_from_slice(&bytes[1..]);
}

fn push_extension(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
    buf.extend_from_slice(&kind.to_be_bytes());
    push_u16(buf, data.len());
    buf.extend_from_slice(data);
}

fn read_u24(bytes: &[u8]) -> usize {
    match bytes {
        [a, b, c, ..] => usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &[u8] = include_bytes!("../../tests/data/test-cert.der");

    #[test]
    fn client_hello_bien_formado() {
        let hello = client_hello(TlsVersion::Tls12, [7; 32]);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len, hello.len() - 5);
        assert_eq!(hello[5], 0x01, "ClientHello");
        assert_eq!(read_u24(&hello[6..9]), hello.len() - 9);
        assert_eq!(&hello[9..11], &[0x03, 0x03]);
        // TLS 1.0 no lleva signature_algorithms: es más corto.
        assert!(client_hello(TlsVersion::Tls10, [7; 32]).len() < hello.len());
    }

    fn server_hello(version: u16, cipher: u16, with_cert: Option<&[u8]>) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        let mut msgs = vec![2];
        push_u24(&mut msgs, body.len());
        msgs.extend_from_slice(&body);
        if let Some(der) = with_cert {
            let mut list = Vec::new();
            push_u24(&mut list, der.len());
            list.extend_from_slice(der);
            let mut cert_body = Vec::new();
            push_u24(&mut cert_body, list.len());
            cert_body.extend_from_slice(&list);
            msgs.push(11);
            push_u24(&mut msgs, cert_body.len());
            msgs.extend_from_slice(&cert_body);
        }
        msgs.extend_from_slice(&[14, 0, 0, 0]);
        // Se parte en dos registros para probar el reensamblado.
        let (a, b) = msgs.split_at(msgs.len() / 2);
        let mut out = Vec::new();
        for part in [a, b] {
            out.extend_from_slice(&[0x16, 0x03, 0x03]);
            push_u16(&mut out, part.len());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn parsea_server_hello_fragmentado_con_certificado() {
        let reply = parse_server_reply(&server_hello(0x0301, 0x0005, Some(CERT))).unwrap();
        let ServerReply::Hello {
            version,
            cipher,
            certificate,
        } = reply
        else {
            panic!("se esperaba ServerHello");
        };
        assert_eq!(
            (version, cipher_name(cipher).as_str()),
            (0x0301, "TLS_RSA_WITH_RC4_128_SHA")
        );
        assert_eq!(certificate.as_deref(), Some(CERT));
        assert!(is_weak_cipher(&cipher_name(cipher)));
    }

    #[test]
    fn parsea_alerta_y_basura() {
        assert_eq!(
            parse_server_reply(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 70]),
            Some(ServerReply::Alert { description: 70 })
        );
        assert_eq!(parse_server_reply(b"HTTP/1.1 400 Bad Request\r\n"), None);
        assert_eq!(
            parse_server_reply(&[0x16, 0x03, 0x01, 0xff, 0xff, 2, 0, 0]),
            None
        );
        assert_eq!(parse_server_reply(&[]), None);
    }

    #[test]
    fn certificado_de_prueba() {
        let info = parse_certificate(CERT).unwrap();
        assert!(
            info.subject.contains("CN=nethunter.test"),
            "{}",
            info.subject
        );
        assert!(info.self_signed);
        assert_eq!(
            info.sans,
            vec!["nethunter.test".to_owned(), "127.0.0.1".to_owned()]
        );
        assert_eq!(info.signature_algorithm, "sha256WithRSAEncryption");
        assert_eq!(
            (info.key_algorithm.as_str(), info.key_bits),
            ("RSA", Some(2048))
        );
        assert!(info.not_after > info.not_before);
        assert!(parse_certificate(b"no es un certificado").is_none());
    }

    #[test]
    fn suites_debiles() {
        assert!(is_weak_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA"));
        assert!(!is_weak_cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        assert_eq!(cipher_name(0x1301), "0x1301");
    }

    /// Servidor rustls local (TLS 1.2 y 1.3) con el certificado de prueba.
    async fn tls_server() -> u16 {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        const KEY: &[u8] = include_bytes!("../../tests/data/test-key.pk8.der");
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(sock).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn analisis_completo_contra_servidor_rustls() {
        let port = tls_server().await;
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let info = analyze(addr, Duration::from_secs(3), &RateLimiter::new(1_000))
            .await
            .expect("servidor TLS");
        let support: Vec<(TlsVersion, Option<bool>)> = info
            .versions
            .iter()
            .map(|v| (v.version, v.supported))
            .collect();
        assert_eq!(
            support,
            vec![
                (TlsVersion::Tls10, Some(false)),
                (TlsVersion::Tls11, Some(false)),
                (TlsVersion::Tls12, Some(true)),
                (TlsVersion::Tls13, Some(true)),
            ]
        );
        let tls12_cipher = info.versions[2].cipher.as_deref().unwrap();
        assert!(tls12_cipher.starts_with("TLS_ECDHE_"), "{tls12_cipher}");
        assert!(!is_weak_cipher(tls12_cipher));
        let cert = info.certificate.expect("certificado");
        assert!(cert.subject.contains("nethunter.test"));
    }

    #[tokio::test]
    async fn servidor_no_tls_no_produce_resultado() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                drop(sock);
            }
        });
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert!(
            analyze(addr, Duration::from_secs(2), &RateLimiter::new(1_000))
                .await
                .is_none()
        );
    }

    #[test]
    fn aleatorios_distintos() {
        assert_ne!(pseudo_random(), pseudo_random());
    }
}
