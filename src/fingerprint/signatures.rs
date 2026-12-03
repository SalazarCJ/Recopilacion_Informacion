//! Firmas: deducen servicio, producto y versión a partir de lo recibido. Funciones puras.

use super::ports::{ProbeKind, service_for_port};
use crate::core::model::{Confidence, Service};
use crate::protocols::http::RawResponse;
use crate::protocols::io::sanitize;

/// Longitud máxima del banner que se conserva.
pub const BANNER_MAX: usize = 200;

/// Confianza cuando solo se conoce el puerto.
pub const PORT_ONLY: u8 = 30;

fn service(
    name: &str,
    product: Option<&str>,
    version: Option<&str>,
    raw: &[u8],
    confidence: u8,
) -> Service {
    Service {
        name: name.to_owned(),
        product: product.map(str::to_owned),
        version: version.map(str::to_owned),
        banner: (!raw.is_empty()).then(|| sanitize(raw, BANNER_MAX)),
        tls: false,
        confidence: Confidence::saturating(confidence),
    }
}

/// Servicio deducido solo del número de puerto (confianza baja).
#[must_use]
pub fn from_port(port: u16, raw: &[u8], tls: bool) -> Option<Service> {
    let name = service_for_port(port)?;
    let mut svc = service(name, None, None, raw, PORT_ONLY);
    svc.tls = tls;
    Some(svc)
}

/// Identifica un banner enviado espontáneamente por el servidor.
#[must_use]
pub fn from_banner(port: u16, raw: &[u8]) -> Option<Service> {
    if raw.is_empty() {
        return None;
    }
    if let Some(svc) = mysql_greeting(raw) {
        return Some(svc);
    }
    if raw[0] == 0xFF {
        // Negociación Telnet (IAC).
        return Some(service("telnet", None, None, raw, 85));
    }
    let text = String::from_utf8_lossy(raw);
    let first = text.lines().next().unwrap_or_default().trim();

    if let Some(rest) = first.strip_prefix("SSH-") {
        return Some(ssh(rest, raw));
    }
    if let Some(rest) = first.strip_prefix("RFB ") {
        let version = rest.trim().split_once('.').map(|(maj, min)| {
            format!(
                "{}.{}",
                maj.trim_start_matches('0'),
                min.trim_start_matches('0')
            )
        });
        return Some(service("vnc", None, version.as_deref(), raw, 95));
    }
    if first.starts_with("220") {
        return Some(ftp_or_smtp(port, first, raw));
    }
    if first.starts_with("+OK") {
        let product = first.contains("Dovecot").then_some("Dovecot");
        return Some(service("pop3", product, None, raw, 85));
    }
    if first.starts_with("* OK") {
        let product = ["Dovecot", "Cyrus", "Courier"]
            .into_iter()
            .find(|p| first.contains(p));
        return Some(service("imap", product, None, raw, 85));
    }
    if first.starts_with("HTTP/") {
        return crate::protocols::http::parse_response(raw).map(|resp| from_http(&resp, false));
    }
    None
}

/// Identifica la respuesta a una sonda.
#[must_use]
pub fn from_reply(kind: ProbeKind, raw: &[u8]) -> Option<Service> {
    let text = String::from_utf8_lossy(raw);
    match kind {
        ProbeKind::Redis => {
            let first = text.lines().next().unwrap_or_default();
            let is_redis = first == "+PONG"
                || first.starts_with("-NOAUTH")
                || first.starts_with("-DENIED")
                || (first.starts_with("-ERR") && first.to_ascii_lowercase().contains("auth"));
            is_redis.then(|| service("redis", Some("Redis"), None, raw, 95))
        }
        ProbeKind::Postgres => match raw {
            [b'S'] | [b'N'] => Some(service("postgresql", Some("PostgreSQL"), None, raw, 85)),
            [b'E', ..] => Some(service("postgresql", Some("PostgreSQL"), None, raw, 70)),
            _ => None,
        },
        ProbeKind::Memcached => {
            let version = text.lines().next()?.strip_prefix("VERSION ")?.trim();
            Some(service(
                "memcached",
                Some("Memcached"),
                Some(version),
                raw,
                95,
            ))
        }
        ProbeKind::Http(_) => {
            crate::protocols::http::parse_response(raw).map(|resp| from_http(&resp, false))
        }
        ProbeKind::None => None,
    }
}

/// Identifica un servidor HTTP por su respuesta.
#[must_use]
pub fn from_http(resp: &RawResponse, tls: bool) -> Service {
    let name = if tls { "https" } else { "http" };
    let banner = resp
        .header("server")
        .map(|s| format!("HTTP {} - Server: {s}", resp.status))
        .unwrap_or_else(|| format!("HTTP {}", resp.status));

    let mut svc = if let Some(svc) = json_service(resp) {
        svc
    } else if let Some((product, version)) = resp.header("server").map(parse_server_header) {
        let confidence = if version.is_some() { 90 } else { 80 };
        service(name, Some(&product), version.as_deref(), &[], confidence)
    } else {
        service(name, None, None, &[], 75)
    };
    svc.banner = Some(sanitize(banner.as_bytes(), BANNER_MAX));
    svc.tls = tls;
    svc
}

/// `nginx/1.18.0 (Ubuntu)` → (`nginx`, `1.18.0`).
#[must_use]
pub fn parse_server_header(value: &str) -> (String, Option<String>) {
    let first = value.split_whitespace().next().unwrap_or(value);
    let (product, version) = match first.split_once('/') {
        Some((p, v)) => (p, Some(v)),
        None => match first.split_once('(') {
            Some((p, v)) => (p, Some(v.trim_end_matches(')'))),
            None => (first, None),
        },
    };
    let product = match product {
        "Apache" => "Apache httpd",
        "Microsoft-IIS" => "Microsoft IIS",
        "Microsoft-HTTPAPI" => "Microsoft HTTPAPI",
        other => other,
    };
    let version = version
        .map(|v| v.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|v| !v.is_empty() && v.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(str::to_owned);
    (product.to_owned(), version)
}

/// Servicios que responden JSON identificable (Elasticsearch, API de Docker).
fn json_service(resp: &RawResponse) -> Option<Service> {
    let json: serde_json::Value = serde_json::from_slice(&resp.body).ok()?;
    if json.get("cluster_name").is_some() && json.pointer("/version/number").is_some() {
        let version = json.pointer("/version/number").and_then(|v| v.as_str());
        return Some(service(
            "elasticsearch",
            Some("Elasticsearch"),
            version,
            &[],
            95,
        ));
    }
    if json.get("ApiVersion").is_some() {
        let version = json.get("Version").and_then(|v| v.as_str());
        return Some(service(
            "docker",
            Some("Docker Engine API"),
            version,
            &[],
            95,
        ));
    }
    None
}

/// `2.0-OpenSSH_8.9p1 Ubuntu-3` → ssh / OpenSSH / 8.9p1.
fn ssh(rest: &str, raw: &[u8]) -> Service {
    let software = rest.split_once('-').map_or("", |(_, s)| s);
    let token = software.split_whitespace().next().unwrap_or_default();
    let (product, version) = match token.split_once('_') {
        Some((p, v)) => (p, Some(v)),
        None => (token, None),
    };
    let product = match product.to_ascii_lowercase().as_str() {
        "dropbear" => "Dropbear",
        _ => product,
    };
    let product = (!product.is_empty()).then_some(product);
    service(
        "ssh",
        product,
        version,
        raw,
        if version.is_some() { 95 } else { 85 },
    )
}

fn ftp_or_smtp(port: u16, first: &str, raw: &[u8]) -> Service {
    const FTP: &[(&str, &str)] = &[
        ("vsFTPd", "vsftpd"),
        ("ProFTPD", "ProFTPD"),
        ("FileZilla Server", "FileZilla Server"),
        ("Pure-FTPd", "Pure-FTPd"),
        ("Microsoft FTP Service", "Microsoft FTP"),
    ];
    const SMTP: &[(&str, &str)] = &[
        ("Postfix", "Postfix"),
        ("Exim", "Exim"),
        ("Sendmail", "Sendmail"),
        ("Microsoft ESMTP MAIL Service", "Microsoft Exchange SMTP"),
        ("OpenSMTPD", "OpenSMTPD"),
    ];
    let ftp = FTP.iter().find(|(marker, _)| first.contains(marker));
    let smtp = SMTP.iter().find(|(marker, _)| first.contains(marker));
    let looks_smtp = smtp.is_some() || first.contains("SMTP") || matches!(port, 25 | 587 | 465);
    if ftp.is_none() && looks_smtp {
        let version = smtp.and_then(|(marker, _)| version_after(first, marker));
        return service(
            "smtp",
            smtp.map(|(_, product)| *product),
            version.as_deref(),
            raw,
            if smtp.is_some() { 90 } else { 75 },
        );
    }
    let version = ftp.and_then(|(marker, _)| version_after(first, marker));
    service(
        "ftp",
        ftp.map(|(_, product)| *product),
        version.as_deref(),
        raw,
        if ftp.is_some() { 90 } else { 75 },
    )
}

/// Primer token con aspecto de versión tras `marker` (p. ej. `ProFTPD 1.3.5a Server`).
fn version_after(text: &str, marker: &str) -> Option<String> {
    let rest = &text[text.find(marker)? + marker.len()..];
    rest.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',')
        .map(|t| t.trim_start_matches(['v', 'V']))
        .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains('.'))
        .map(|t| t.trim_end_matches(['.', ';', ']']).to_owned())
}

/// Saludo inicial de MySQL/MariaDB (protocolo 10) o paquete de error de acceso.
fn mysql_greeting(raw: &[u8]) -> Option<Service> {
    let payload = raw.get(4..)?;
    let declared = usize::from(raw[0]) | usize::from(raw[1]) << 8 | usize::from(raw[2]) << 16;
    if declared == 0 || declared > 1024 {
        return None;
    }
    match payload.first()? {
        0x0a => {
            let end = payload.iter().skip(1).position(|&b| b == 0)? + 1;
            let version = std::str::from_utf8(payload.get(1..end)?).ok()?;
            if version.is_empty() || !version.chars().all(|c| c.is_ascii_graphic()) {
                return None;
            }
            let (product, version) = match version.find("MariaDB") {
                Some(_) => {
                    let clean = version.trim_start_matches("5.5.5-");
                    ("MariaDB", clean.split('-').next().unwrap_or(clean))
                }
                None => ("MySQL", version.split('-').next().unwrap_or(version)),
            };
            Some(service("mysql", Some(product), Some(version), raw, 95))
        }
        0xff => {
            let text = String::from_utf8_lossy(payload);
            (text.contains("MySQL")
                || text.contains("MariaDB")
                || text.contains("allowed to connect"))
            .then(|| service("mysql", None, None, raw, 85))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::http::parse_response;

    fn pv(svc: &Service) -> (&str, Option<&str>, Option<&str>) {
        (
            svc.name.as_str(),
            svc.product.as_deref(),
            svc.version.as_deref(),
        )
    }

    #[test]
    fn ssh() {
        let svc = from_banner(22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n").unwrap();
        assert_eq!(pv(&svc), ("ssh", Some("OpenSSH"), Some("8.9p1")));
        assert_eq!(svc.confidence.value(), 95);
        let svc = from_banner(2222, b"SSH-2.0-dropbear_2022.83\r\n").unwrap();
        assert_eq!(pv(&svc), ("ssh", Some("Dropbear"), Some("2022.83")));
        let svc = from_banner(22, b"SSH-1.99-Cisco-1.25\r\n").unwrap();
        assert_eq!(pv(&svc), ("ssh", Some("Cisco-1.25"), None));
    }

    #[test]
    fn ftp() {
        let svc = from_banner(21, b"220 (vsFTPd 3.0.3)\r\n").unwrap();
        assert_eq!(pv(&svc), ("ftp", Some("vsftpd"), Some("3.0.3")));
        let svc = from_banner(
            21,
            b"220 ProFTPD 1.3.5a Server (Debian) [::ffff:10.0.0.5]\r\n",
        )
        .unwrap();
        assert_eq!(pv(&svc), ("ftp", Some("ProFTPD"), Some("1.3.5a")));
        let svc = from_banner(2121, b"220 Bienvenido\r\n").unwrap();
        assert_eq!(pv(&svc), ("ftp", None, None));
    }

    #[test]
    fn smtp() {
        let svc = from_banner(25, b"220 mail.ejemplo.com ESMTP Postfix (Ubuntu)\r\n").unwrap();
        assert_eq!(pv(&svc), ("smtp", Some("Postfix"), None));
        let svc = from_banner(25, b"220 mx ESMTP Exim 4.94.2 Tue, 01 Dec 2026\r\n").unwrap();
        assert_eq!(pv(&svc), ("smtp", Some("Exim"), Some("4.94.2")));
        let svc = from_banner(587, b"220 servidor listo\r\n").unwrap();
        assert_eq!(svc.name, "smtp");
    }

    #[test]
    fn correo_y_vnc_y_telnet() {
        assert_eq!(
            from_banner(110, b"+OK Dovecot ready.\r\n")
                .unwrap()
                .product
                .as_deref(),
            Some("Dovecot")
        );
        assert_eq!(
            from_banner(143, b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
                .unwrap()
                .name,
            "imap"
        );
        let vnc = from_banner(5900, b"RFB 003.008\n").unwrap();
        assert_eq!(pv(&vnc), ("vnc", None, Some("3.8")));
        assert_eq!(from_banner(23, &[0xff, 0xfd, 0x18]).unwrap().name, "telnet");
    }

    #[test]
    fn mysql_y_mariadb() {
        let mut greeting = vec![0x4a, 0, 0, 0, 0x0a];
        greeting.extend_from_slice(b"8.0.36-0ubuntu0.22.04.1\0rest");
        assert_eq!(
            pv(&from_banner(3306, &greeting).unwrap()),
            ("mysql", Some("MySQL"), Some("8.0.36"))
        );
        let mut maria = vec![0x4a, 0, 0, 0, 0x0a];
        maria.extend_from_slice(b"5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\0");
        assert_eq!(
            pv(&from_banner(3306, &maria).unwrap()),
            ("mysql", Some("MariaDB"), Some("10.6.12"))
        );
        let mut denied = vec![0x40, 0, 0, 0, 0xff, 0x6a, 0x04];
        denied.extend_from_slice(b"Host '10.0.0.9' is not allowed to connect to this MySQL server");
        assert_eq!(from_banner(3306, &denied).unwrap().name, "mysql");
    }

    #[test]
    fn respuestas_a_sondas() {
        assert_eq!(
            from_reply(ProbeKind::Redis, b"+PONG\r\n")
                .unwrap()
                .banner
                .as_deref(),
            Some("+PONG")
        );
        assert!(from_reply(ProbeKind::Redis, b"-NOAUTH Authentication required.\r\n").is_some());
        assert!(from_reply(ProbeKind::Redis, b"HTTP/1.1 400\r\n").is_none());
        assert_eq!(
            from_reply(ProbeKind::Postgres, b"N").unwrap().name,
            "postgresql"
        );
        let mc = from_reply(ProbeKind::Memcached, b"VERSION 1.6.21\r\n").unwrap();
        assert_eq!(pv(&mc), ("memcached", Some("Memcached"), Some("1.6.21")));
        assert!(from_reply(ProbeKind::None, b"algo").is_none());
    }

    #[test]
    fn cabecera_server() {
        assert_eq!(
            parse_server_header("nginx/1.18.0 (Ubuntu)"),
            ("nginx".into(), Some("1.18.0".into()))
        );
        assert_eq!(
            parse_server_header("Apache/2.4.41 (Ubuntu)"),
            ("Apache httpd".into(), Some("2.4.41".into()))
        );
        assert_eq!(
            parse_server_header("Microsoft-IIS/10.0"),
            ("Microsoft IIS".into(), Some("10.0".into()))
        );
        assert_eq!(
            parse_server_header("Jetty(9.4.43.v20210629)"),
            ("Jetty".into(), Some("9.4.43.v20210629".into()))
        );
        assert_eq!(
            parse_server_header("cloudflare"),
            ("cloudflare".into(), None)
        );
        assert_eq!(parse_server_header("Apache"), ("Apache httpd".into(), None));
    }

    #[test]
    fn http_y_json() {
        let resp = parse_response(b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\n\r\n").unwrap();
        let svc = from_http(&resp, true);
        assert_eq!(pv(&svc), ("https", Some("lighttpd"), Some("1.4.59")));
        assert!(svc.tls);

        let es = parse_response(
            b"HTTP/1.1 200 OK\r\n\r\n{\"cluster_name\":\"c\",\"version\":{\"number\":\"7.10.2\"}}",
        )
        .unwrap();
        assert_eq!(
            pv(&from_http(&es, false)),
            ("elasticsearch", Some("Elasticsearch"), Some("7.10.2"))
        );

        let docker = parse_response(
            b"HTTP/1.1 200 OK\r\n\r\n{\"Version\":\"24.0.7\",\"ApiVersion\":\"1.43\"}",
        )
        .unwrap();
        assert_eq!(
            pv(&from_http(&docker, false)),
            ("docker", Some("Docker Engine API"), Some("24.0.7"))
        );
    }

    #[test]
    fn desconocido_y_puerto() {
        assert!(from_banner(4444, b"\x00\x01\x02basura").is_none());
        assert!(from_banner(4444, b"").is_none());
        let svc = from_port(3389, b"", false).unwrap();
        assert_eq!(
            (svc.name.as_str(), svc.confidence.value()),
            ("ms-wbt-server", PORT_ONLY)
        );
        assert!(from_port(4444, b"", false).is_none());
    }

    #[test]
    fn banners_hostiles_se_sanean() {
        let svc = from_banner(21, b"220 \x1b[2J\x1b[31mFTP\x07 listo\r\n").unwrap();
        let banner = svc.banner.unwrap();
        assert!(
            !banner.contains('\x1b') && !banner.contains('\x07'),
            "{banner}"
        );
        let long = [b"220 ".as_slice(), &[b'A'; 5000]].concat();
        let banner = from_banner(21, &long).unwrap().banner.unwrap();
        assert!(banner.chars().count() <= BANNER_MAX + 1);
    }
}
