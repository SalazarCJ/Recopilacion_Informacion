//! Reglas de evaluación. Cada regla examina un puerto ya analizado y devuelve hallazgos
//! con evidencia observable y recomendación.
//!
//! Identificadores estables: `NH-SVC-*` (servicios), `NH-TLS-*`, `NH-HTTP-*`, `NH-DNS-*`,
//! y `NH-<id del catálogo>` para CVE/EOL.

use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};

use super::catalog::{Catalog, EntryKind};
use crate::core::model::{
    CertificateInfo, Evidence, Finding, FindingStatus, HttpInfo, PortResult, Service, Severity,
    TlsInfo,
};
use crate::fingerprint::signatures::parse_server_header;
use crate::protocols::tls::is_weak_cipher;

/// Contexto común a todas las reglas de un puerto.
pub struct PortContext<'a> {
    /// Host.
    pub host: Ipv4Addr,
    /// Puerto analizado.
    pub port: &'a PortResult,
    /// Momento de la evaluación (para caducidades).
    pub now: DateTime<Utc>,
}

impl PortContext<'_> {
    fn finding(
        &self,
        id: &str,
        severity: Severity,
        status: FindingStatus,
        [title, description, recommendation]: [&str; 3],
        evidence: Vec<Evidence>,
    ) -> Finding {
        Finding {
            id: id.to_owned(),
            title: title.to_owned(),
            description: description.to_owned(),
            severity,
            status,
            host: self.host,
            port: Some(self.port.port),
            evidence,
            cves: Vec::new(),
            recommendation: recommendation.to_owned(),
        }
    }
}

fn evidence(source: &str, detail: impl Into<String>) -> Evidence {
    Evidence {
        source: source.to_owned(),
        detail: detail.into(),
    }
}

fn service_evidence(svc: &Service, port: u16) -> Evidence {
    let detail = match &svc.banner {
        Some(banner) => format!("{port}/tcp {} · «{banner}»", svc.display_name()),
        None => format!(
            "{port}/tcp {} (confianza {}%)",
            svc.display_name(),
            svc.confidence.value()
        ),
    };
    evidence("servicio", detail)
}

/// Reglas sobre el servicio expuesto.
#[must_use]
pub fn service_rules(ctx: &PortContext<'_>) -> Vec<Finding> {
    use FindingStatus::{Confirmed, Potential};
    use Severity::{Critical, High, Info, Low, Medium};
    let Some(svc) = &ctx.port.service else {
        return Vec::new();
    };
    let ev = || vec![service_evidence(svc, ctx.port.port)];
    let banner = svc.banner.as_deref().unwrap_or_default();
    let identified = svc.confidence.value() > crate::fingerprint::signatures::PORT_ONLY;
    // Con identificación solo por puerto el hallazgo es potencial.
    let certainty = if identified { Confirmed } else { Potential };
    let mut out = Vec::new();
    let mut add = |id: &str, sev, status, texts: [&str; 3]| {
        out.push(ctx.finding(id, sev, status, texts, ev()));
    };

    match svc.name.as_str() {
        "telnet" => add(
            "NH-SVC-001",
            High,
            certainty,
            [
                "Telnet expuesto",
                "Telnet transmite credenciales y sesiones sin cifrar; cualquiera en la ruta de red puede capturarlas.",
                "Desactive Telnet y use SSH. Si el dispositivo no lo permite, restrinja el acceso a una red de gestión.",
            ],
        ),
        "ftp" if !svc.tls => add(
            "NH-SVC-002",
            Medium,
            certainty,
            [
                "FTP sin cifrar",
                "FTP envía usuario, contraseña y archivos en claro.",
                "Sustitúyalo por SFTP o FTPS, o limite su uso a redes de confianza.",
            ],
        ),
        "pop3" | "imap" | "smtp" if !svc.tls => add(
            "NH-SVC-003",
            Low,
            Potential,
            [
                "Servicio de correo sin TLS implícito",
                "El servicio acepta conexiones en claro; si no exige STARTTLS antes de autenticar, las credenciales viajan sin cifrar.",
                "Exija STARTTLS antes de la autenticación o use los puertos con TLS implícito (993, 995, 465).",
            ],
        ),
        "redis" if banner.starts_with("+PONG") => add(
            "NH-SVC-004",
            Critical,
            Confirmed,
            [
                "Redis accesible sin autenticación",
                "Redis respondió a PING sin pedir credenciales: cualquiera con acceso de red puede leer, modificar o borrar los datos y, en muchos casos, ejecutar código.",
                "Active la autenticación (requirepass/ACL), enlace Redis solo a interfaces internas (bind) y filtre el puerto.",
            ],
        ),
        "redis" => add(
            "NH-SVC-004b",
            Low,
            Confirmed,
            [
                "Redis expuesto (con autenticación)",
                "Redis es accesible por red aunque exige autenticación.",
                "Restrinja el acceso por red al servicio a los clientes que lo necesiten.",
            ],
        ),
        "docker" if !svc.tls => add(
            "NH-SVC-005",
            Critical,
            certainty,
            [
                "API de Docker expuesta sin TLS",
                "La API de Docker sin autenticación permite crear contenedores con acceso al sistema anfitrión: equivale a acceso root.",
                "No exponga el socket de Docker por TCP; si es imprescindible, use TLS con autenticación mutua (puerto 2376).",
            ],
        ),
        "elasticsearch" if identified => add(
            "NH-SVC-006",
            High,
            Confirmed,
            [
                "Elasticsearch accesible sin autenticación",
                "El clúster devolvió su información sin credenciales; es probable que los índices sean legibles.",
                "Active la seguridad de Elasticsearch (xpack.security), use TLS y restrinja el acceso por red.",
            ],
        ),
        "memcached" => add(
            "NH-SVC-007",
            High,
            certainty,
            [
                "Memcached expuesto",
                "Memcached no tiene autenticación: expone datos en caché y puede usarse para ataques de amplificación.",
                "Enlace Memcached a localhost o a la red interna y filtre el puerto 11211.",
            ],
        ),
        "mysql" if banner.contains("not allowed to connect") => add(
            "NH-SVC-008",
            Info,
            Confirmed,
            [
                "MySQL accesible por red (con restricción de host)",
                "El servidor rechaza este origen, pero el puerto es alcanzable.",
                "Filtre el puerto en el cortafuegos para los orígenes no autorizados.",
            ],
        ),
        "mysql" | "postgresql" | "ms-sql" | "oracle" | "mongodb" | "couchdb" => add(
            "NH-SVC-008",
            Medium,
            Potential,
            [
                "Base de datos expuesta en la red",
                "El motor de base de datos acepta conexiones de red desde este origen; queda expuesto a fuerza bruta y a vulnerabilidades del servidor.",
                "Restrinja el acceso a los servidores de aplicación (cortafuegos, bind a interfaces internas) y exija TLS.",
            ],
        ),
        "ms-wbt-server" => add(
            "NH-SVC-009",
            Medium,
            Potential,
            [
                "Escritorio remoto (RDP) expuesto",
                "RDP es objetivo habitual de fuerza bruta y de vulnerabilidades críticas.",
                "Exponga RDP solo a través de VPN o pasarela, con NLA y MFA.",
            ],
        ),
        "vnc" => add(
            "NH-SVC-010",
            Medium,
            certainty,
            [
                "VNC expuesto",
                "VNC suele usar contraseñas cortas y cifrado débil o inexistente.",
                "Acceda a VNC solo a través de un túnel SSH o VPN.",
            ],
        ),
        "microsoft-ds" | "netbios-ssn" | "msrpc" => add(
            "NH-SVC-011",
            Low,
            Potential,
            [
                "Servicios de red de Windows expuestos",
                "SMB/RPC/NetBIOS amplían la superficie de ataque (enumeración, movimiento lateral).",
                "Limite SMB y RPC a las redes que los necesitan; desactive SMBv1.",
            ],
        ),
        "wsman" | "wsmans" => add(
            "NH-SVC-012",
            Medium,
            Potential,
            [
                "Administración remota de Windows (WinRM) expuesta",
                "WinRM permite ejecutar comandos remotamente con credenciales válidas.",
                "Restrinja WinRM a redes de administración.",
            ],
        ),
        "modbus" | "s7comm" | "dnp3" | "ethernet-ip" => add(
            "NH-SVC-013",
            High,
            Potential,
            [
                "Protocolo industrial expuesto",
                "Los protocolos industriales carecen de autenticación: cualquiera con acceso puede leer o modificar el proceso.",
                "Aísle la red de control (segmentación, cortafuegos industrial) y monitorice el tráfico.",
            ],
        ),
        "kubelet" | "kubernetes-api" | "etcd" => add(
            "NH-SVC-014",
            High,
            Potential,
            [
                "Componente de Kubernetes expuesto",
                "La API de Kubernetes, el kubelet o etcd permiten controlar el clúster si la autenticación es débil.",
                "Restrinja el acceso por red y verifique la autenticación y autorización (RBAC).",
            ],
        ),
        "cwmp" => add(
            "NH-SVC-015",
            Medium,
            Potential,
            [
                "Gestión remota TR-069 expuesta",
                "El servicio CWMP de routers ha sido objetivo de campañas de explotación masiva.",
                "Limite TR-069 a la red del proveedor o desactívelo.",
            ],
        ),
        "mqtt" => add(
            "NH-SVC-016",
            Medium,
            Potential,
            [
                "Broker MQTT sin TLS",
                "MQTT en claro expone mensajes y credenciales; muchos brokers aceptan clientes anónimos.",
                "Use MQTT sobre TLS (8883) con autenticación de clientes.",
            ],
        ),
        "jetdirect" | "printer" | "ipp" => add(
            "NH-SVC-017",
            Low,
            Potential,
            [
                "Servicio de impresión expuesto",
                "Las impresoras de red suelen tener firmware desactualizado y permiten imprimir trabajos arbitrarios.",
                "Limite el acceso a las impresoras a los equipos que las usan.",
            ],
        ),
        _ => {}
    }

    if let Some(protocol) = banner.strip_prefix("SSH-") {
        if protocol.starts_with("1.") && !protocol.starts_with("1.99") {
            add(
                "NH-SVC-018",
                High,
                Confirmed,
                [
                    "SSH versión 1",
                    "El protocolo SSH-1 tiene debilidades criptográficas conocidas.",
                    "Desactive SSH-1 y use exclusivamente SSH-2.",
                ],
            );
        }
    }
    out
}

/// Reglas TLS (versiones, suites, certificado).
#[must_use]
pub fn tls_rules(ctx: &PortContext<'_>, tls: &TlsInfo) -> Vec<Finding> {
    use FindingStatus::{Confirmed, Informational};
    use Severity::{High, Info, Medium};
    let mut out = Vec::new();
    let supported: Vec<_> = tls.supported().collect();

    let deprecated: Vec<String> = supported
        .iter()
        .filter(|v| v.version.is_deprecated())
        .map(|v| v.version.to_string())
        .collect();
    if !deprecated.is_empty() {
        out.push(ctx.finding(
            "NH-TLS-001", Medium, Confirmed, ["Versiones de TLS obsoletas aceptadas",
            "El servidor acepta TLS 1.0/1.1, retirados por el RFC 8996 por debilidades criptográficas.",
            "Desactive TLS 1.0 y 1.1 y mantenga TLS 1.2 y 1.3."],
            vec![evidence("tls", format!("acepta {}", deprecated.join(", ")))],
        ));
    }
    if !supported.iter().any(|v| !v.version.is_deprecated()) && !supported.is_empty() {
        out.push(ctx.finding(
            "NH-TLS-002",
            High,
            Confirmed,
            [
                "Sin soporte de TLS 1.2 ni 1.3",
                "El servidor solo ofrece versiones obsoletas de TLS.",
                "Actualice el software o firmware para soportar TLS 1.2 y 1.3.",
            ],
            vec![evidence("tls", "TLS 1.2 y 1.3 rechazados")],
        ));
    }
    for weak in supported
        .iter()
        .filter(|v| v.cipher.as_deref().is_some_and(is_weak_cipher))
    {
        out.push(ctx.finding(
            "NH-TLS-003", Medium, Confirmed, ["Suite de cifrado débil elegida por el servidor",
            "Teniendo alternativas robustas, el servidor eligió una suite con RC4, 3DES u otro algoritmo débil.",
            "Desactive las suites RC4, 3DES, NULL y EXPORT y priorice ECDHE con AES-GCM o ChaCha20."],
            vec![evidence("tls", format!("{}: {}", weak.version, weak.cipher.as_deref().unwrap_or_default()))],
        ));
    }
    if supported
        .iter()
        .all(|v| v.version != crate::core::model::TlsVersion::Tls13)
        && !supported.is_empty()
    {
        out.push(ctx.finding(
            "NH-TLS-004",
            Info,
            Informational,
            [
                "TLS 1.3 no disponible",
                "TLS 1.3 mejora la seguridad y el rendimiento del handshake.",
                "Active TLS 1.3 si el software lo permite.",
            ],
            vec![evidence("tls", "TLS 1.3 rechazado o no concluyente")],
        ));
    }
    if let Some(cert) = &tls.certificate {
        out.extend(certificate_rules(ctx, cert));
    }
    out
}

fn certificate_rules(ctx: &PortContext<'_>, cert: &CertificateInfo) -> Vec<Finding> {
    use FindingStatus::Confirmed;
    use Severity::{High, Low, Medium};
    let mut out = Vec::new();
    let subject = || {
        evidence(
            "certificado",
            format!("sujeto «{}», emisor «{}»", cert.subject, cert.issuer),
        )
    };
    let validity = || {
        evidence(
            "certificado",
            format!(
                "válido del {} al {}",
                cert.not_before.format("%Y-%m-%d"),
                cert.not_after.format("%Y-%m-%d")
            ),
        )
    };

    if cert.not_after < ctx.now {
        out.push(ctx.finding(
            "NH-TLS-010", High, Confirmed, ["Certificado caducado",
            "Los clientes muestran advertencias y los usuarios se acostumbran a ignorarlas, lo que facilita ataques de intermediario.",
            "Renueve el certificado y automatice la renovación (p. ej. ACME)."],
            vec![subject(), validity()],
        ));
    } else if cert.not_after < ctx.now + Duration::days(30) {
        out.push(ctx.finding(
            "NH-TLS-011",
            Low,
            Confirmed,
            [
                "El certificado caduca en menos de 30 días",
                "El certificado está próximo a caducar.",
                "Renueve el certificado y automatice la renovación.",
            ],
            vec![subject(), validity()],
        ));
    }
    if cert.not_before > ctx.now {
        out.push(ctx.finding(
            "NH-TLS-012", Medium, Confirmed, ["Certificado aún no válido",
            "La fecha de inicio de validez es futura: el certificado se rechaza o el reloj del servidor es incorrecto.",
            "Revise el certificado y la sincronización horaria (NTP)."],
            vec![subject(), validity()],
        ));
    }
    if cert.self_signed {
        out.push(ctx.finding(
            "NH-TLS-013", Low, Confirmed, ["Certificado autofirmado",
            "Los clientes no pueden verificar la identidad del servidor, lo que permite suplantaciones.",
            "Use un certificado emitido por una CA de confianza (pública o corporativa)."],
            vec![subject()],
        ));
    }
    let sig = cert.signature_algorithm.to_ascii_lowercase();
    if sig.contains("md5") || sig.contains("sha1") {
        out.push(ctx.finding(
            "NH-TLS-014",
            Medium,
            Confirmed,
            [
                "Firma del certificado con algoritmo débil",
                "MD5 y SHA-1 admiten colisiones prácticas.",
                "Emita el certificado con SHA-256 o superior.",
            ],
            vec![evidence(
                "certificado",
                format!("firma {}", cert.signature_algorithm),
            )],
        ));
    }
    if cert.key_algorithm == "RSA" && cert.key_bits.is_some_and(|bits| bits < 2048) {
        out.push(ctx.finding(
            "NH-TLS-015",
            Medium,
            Confirmed,
            [
                "Clave RSA demasiado corta",
                "Las claves RSA de menos de 2048 bits se consideran insuficientes.",
                "Genere una clave RSA de al menos 2048 bits (o ECDSA P-256).",
            ],
            vec![evidence(
                "certificado",
                format!("RSA {} bits", cert.key_bits.unwrap_or_default()),
            )],
        ));
    }
    out
}

/// Reglas sobre la respuesta HTTP.
#[must_use]
pub fn http_rules(ctx: &PortContext<'_>, http: &HttpInfo) -> Vec<Finding> {
    use FindingStatus::{Confirmed, Potential};
    use Severity::{Info, Low};
    let mut out = Vec::new();
    let status = || evidence("http", format!("GET / → {}", http.status));
    let missing = |name: &str| http.header(name).is_none();
    // Las páginas de error 5xx no son representativas de las cabeceras de la aplicación:
    // solo se evalúan las reglas que no dependen de ellas.
    let representative = http.status < 500;

    if representative && http.tls && missing("strict-transport-security") {
        out.push(ctx.finding(
            "NH-HTTP-001", Low, Confirmed, ["HTTPS sin HSTS",
            "Sin Strict-Transport-Security, un atacante puede degradar la primera conexión a HTTP.",
            "Envíe Strict-Transport-Security: max-age=31536000; includeSubDomains."],
            vec![status()],
        ));
    }
    let csp = http.header("content-security-policy").unwrap_or_default();
    if representative && missing("x-frame-options") && !csp.contains("frame-ancestors") {
        out.push(ctx.finding(
            "NH-HTTP-002",
            Low,
            Confirmed,
            [
                "Sin protección frente a clickjacking",
                "La página puede incrustarse en un marco de otro sitio.",
                "Envíe X-Frame-Options: DENY o la directiva CSP frame-ancestors.",
            ],
            vec![status()],
        ));
    }
    if representative && missing("x-content-type-options") {
        out.push(ctx.finding(
            "NH-HTTP-003",
            Info,
            Confirmed,
            [
                "Sin X-Content-Type-Options",
                "El navegador puede interpretar el contenido con un tipo distinto al declarado.",
                "Envíe X-Content-Type-Options: nosniff.",
            ],
            vec![status()],
        ));
    }
    if representative && csp.is_empty() {
        out.push(ctx.finding(
            "NH-HTTP-004",
            Info,
            Confirmed,
            [
                "Sin Content-Security-Policy",
                "Una CSP reduce el impacto de inyecciones de scripts (XSS).",
                "Defina una Content-Security-Policy restrictiva.",
            ],
            vec![status()],
        ));
    }
    let disclosed: Vec<String> = ["server", "x-powered-by", "x-aspnet-version"]
        .iter()
        .filter_map(|name| http.header(name).map(|value| (name, value)))
        .filter(|(_, value)| value.chars().any(|c| c.is_ascii_digit()))
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    if !disclosed.is_empty() {
        out.push(ctx.finding(
            "NH-HTTP-005", Info, Confirmed, ["Divulgación de versiones de software",
            "Las cabeceras revelan software y versión, lo que facilita buscar vulnerabilidades.",
            "Oculte las versiones (p. ej. server_tokens off, ServerTokens Prod, expose_php = Off)."],
            disclosed.into_iter().map(|d| evidence("http", d)).collect(),
        ));
    }
    for cookie in http.headers.iter().filter(|h| h.name == "set-cookie") {
        let lower = cookie.value.to_ascii_lowercase();
        let name = cookie.value.split('=').next().unwrap_or_default();
        let lacks_secure = http.tls && !lower.contains("secure");
        if lacks_secure || !lower.contains("httponly") {
            out.push(ctx.finding(
                "NH-HTTP-006", Low, Confirmed, ["Cookie sin atributos de seguridad",
                "Las cookies sin Secure pueden enviarse por HTTP; sin HttpOnly son accesibles desde JavaScript.",
                "Marque las cookies de sesión con Secure, HttpOnly y SameSite."],
                vec![evidence("http", format!("cookie «{name}»"))],
            ));
        }
    }
    let redirects_to_https = (300..400).contains(&http.status)
        && http
            .header("location")
            .is_some_and(|l| l.starts_with("https://"));
    if !http.tls && !redirects_to_https {
        out.push(ctx.finding(
            "NH-HTTP-007",
            Low,
            Potential,
            [
                "Servicio web sin cifrar",
                "El contenido y las credenciales que se envíen viajan en claro.",
                "Sirva el sitio por HTTPS y redirija HTTP a HTTPS.",
            ],
            vec![status()],
        ));
    }
    out
}

/// Reglas DNS.
#[must_use]
pub fn dns_rules(ctx: &PortContext<'_>, dns: &crate::core::model::DnsInfo) -> Vec<Finding> {
    use FindingStatus::Confirmed;
    use Severity::{Low, Medium};
    let mut out = Vec::new();
    if dns.recursive_answer {
        out.push(ctx.finding(
            "NH-DNS-001", Medium, Confirmed, ["Resolución recursiva disponible",
            "El servidor resolvió un dominio externo para este origen. Si es accesible desde Internet, es un resolvedor abierto utilizable en ataques de amplificación.",
            "Limite la recursión a las redes internas (allow-recursion / access-control)."],
            vec![evidence("dns", "example.com resuelto con RA=1")],
        ));
    }
    if let Some(version) = &dns.version_bind {
        out.push(ctx.finding(
            "NH-DNS-002",
            Low,
            Confirmed,
            [
                "El servidor DNS revela su versión",
                "La consulta version.bind devuelve el software del servidor.",
                "Oculte la versión (p. ej. version \"none\"; en BIND).",
            ],
            vec![evidence("dns", format!("version.bind = «{version}»"))],
        ));
    }
    out
}

/// Componentes de software (producto, versión) visibles en un puerto.
#[must_use]
pub fn components(port: &PortResult) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    if let Some(Service {
        product: Some(product),
        version: Some(version),
        ..
    }) = &port.service
    {
        found.push((product.clone(), version.clone()));
    }
    if let Some(http) = &port.http {
        for name in ["server", "x-powered-by"] {
            for token in http.header(name).unwrap_or_default().split_whitespace() {
                if let (product, Some(version)) = parse_server_header(token) {
                    found.push((product, version));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Correlación informativa con el catálogo CVE/EOL. Siempre `Potential`.
#[must_use]
pub fn catalog_rules(ctx: &PortContext<'_>, catalog: &Catalog) -> Vec<Finding> {
    let mut out = Vec::new();
    for (product, version) in components(ctx.port) {
        for entry in catalog.matches(&product, &version) {
            let mut finding = ctx.finding(
                &format!("NH-{}", entry.id),
                entry.severity,
                FindingStatus::Potential,
                [
                &entry.title,
                &format!(
                    "{} Coincidencia basada solo en la versión anunciada ({product} {version}): \
                     las distribuciones aplican parches sin cambiar la versión, verifíquelo.",
                    entry.description
                ),
                &entry.recommendation,
                ],
                vec![evidence("versión", format!("{product} {version}"))],
            );
            if entry.kind == EntryKind::Cve {
                finding.cves.push(entry.id.clone());
            }
            finding.evidence.extend(
                entry
                    .references
                    .iter()
                    .map(|r| evidence("referencia", r.clone())),
            );
            out.push(finding);
        }
    }
    out
}
