//! Modelo de resultados compartido por todos los módulos (descubrimiento, escáner,
//! fingerprinting, protocolos, evaluación, informes, almacenamiento y TUI).
//!
//! Son estructuras de datos planas y (de)serializables: no contienen lógica de red. Se
//! guardan en el historial como JSON, así que los campos nuevos deben tener
//! `#[serde(default)]` para poder leer auditorías antiguas.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::engine::Stage;

/// Dirección MAC de 48 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Crea una dirección a partir de sus bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Bytes de la dirección.
    #[must_use]
    pub const fn bytes(&self) -> [u8; 6] {
        self.0
    }

    /// Identificador de fabricante (OUI): los tres primeros bytes.
    #[must_use]
    pub const fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    /// Indica si la dirección es administrada localmente (bit U/L activo): MAC aleatorias
    /// de móviles, máquinas virtuales, contenedores… Su OUI no identifica un fabricante.
    #[must_use]
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// Indica si es la dirección nula `00:00:00:00:00:00`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }
}

impl FromStr for MacAddress {
    type Err = String;

    /// Acepta `aa:bb:cc:dd:ee:ff` o `aa-bb-cc-dd-ee-ff` (mayúsculas o minúsculas).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; 6];
        let mut parts = s.trim().split([':', '-']);
        for byte in &mut bytes {
            let part = parts.next().ok_or_else(|| format!("MAC incompleta: {s}"))?;
            if part.len() != 2 {
                return Err(format!("MAC inválida: {s}"));
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| format!("MAC inválida: {s}"))?;
        }
        if parts.next().is_some() {
            return Err(format!("MAC demasiado larga: {s}"));
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl Serialize for MacAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Estado de disponibilidad de un host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    /// El host respondió.
    Up,
    /// El host no respondió a ninguna sonda.
    Down,
    /// No se pudo determinar (p. ej. errores locales).
    Unknown,
}

/// Evidencia por la que un host se considera activo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpReason {
    /// La dirección pertenece a una interfaz de este equipo.
    LocalInterface,
    /// Un puerto aceptó la conexión TCP.
    TcpOpen {
        /// Puerto que respondió.
        port: u16,
    },
    /// Un puerto respondió con RST: el host existe aunque el puerto esté cerrado.
    TcpRefused {
        /// Puerto que respondió.
        port: u16,
    },
    /// El host figura en la caché ARP del sistema (red local).
    ArpCache,
}

impl fmt::Display for UpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalInterface => f.write_str("interfaz local"),
            Self::TcpOpen { port } => write!(f, "tcp/{port} abierto"),
            Self::TcpRefused { port } => write!(f, "tcp/{port} rechazado (RST)"),
            Self::ArpCache => f.write_str("caché ARP"),
        }
    }
}

/// Protocolo de transporte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    Tcp,
}

/// Estado de un puerto según la respuesta a la conexión.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// La conexión se completó.
    Open,
    /// El host respondió con rechazo (RST).
    Closed,
    /// Sin respuesta dentro del timeout.
    Filtered,
}

/// Nivel de confianza de una identificación, de 0 a 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Confidence(u8);

impl Confidence {
    /// Crea un nivel de confianza; `None` si supera 100.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 100 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Crea un nivel de confianza recortando a 100.
    #[must_use]
    pub const fn saturating(value: u8) -> Self {
        Self(if value > 100 { 100 } else { value })
    }

    /// Valor numérico (0–100).
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Confidence {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value).ok_or_else(|| format!("confianza fuera de rango: {value}"))
    }
}

impl From<Confidence> for u8 {
    fn from(value: Confidence) -> Self {
        value.0
    }
}

/// Servicio identificado en un puerto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Nombre del servicio (`http`, `ssh`, …).
    pub name: String,
    /// Producto detectado (`OpenSSH`, `nginx`, …).
    pub product: Option<String>,
    /// Versión detectada.
    pub version: Option<String>,
    /// Respuesta recibida, ya saneada y truncada.
    pub banner: Option<String>,
    /// El servicio se sirve sobre TLS.
    #[serde(default)]
    pub tls: bool,
    /// Confianza de la identificación.
    pub confidence: Confidence,
}

impl Service {
    /// `producto versión`, o el nombre del servicio si no hay producto.
    #[must_use]
    pub fn display_name(&self) -> String {
        match (&self.product, &self.version) {
            (Some(product), Some(version)) => format!("{product} {version}"),
            (Some(product), None) => product.clone(),
            _ => self.name.clone(),
        }
    }
}

/// Cabecera HTTP (nombre en minúsculas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    /// Nombre en minúsculas.
    pub name: String,
    /// Valor saneado.
    pub value: String,
}

/// Respuesta HTTP analizada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpInfo {
    /// Se obtuvo sobre TLS.
    pub tls: bool,
    /// Código de estado.
    pub status: u16,
    /// Cabeceras recibidas (como mucho 64).
    pub headers: Vec<HttpHeader>,
    /// Título de la página, si la respuesta era HTML.
    pub title: Option<String>,
}

impl HttpInfo {
    /// Valor de una cabecera (nombre sin distinguir mayúsculas).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

/// Versión del protocolo TLS/SSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    /// TLS 1.0 (obsoleto, RFC 8996).
    Tls10,
    /// TLS 1.1 (obsoleto, RFC 8996).
    Tls11,
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl TlsVersion {
    /// Todas las versiones, de la más antigua a la más reciente.
    pub const ALL: [Self; 4] = [Self::Tls10, Self::Tls11, Self::Tls12, Self::Tls13];

    /// Indica si está obsoleta.
    #[must_use]
    pub const fn is_deprecated(self) -> bool {
        matches!(self, Self::Tls10 | Self::Tls11)
    }
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls10 => "TLS 1.0",
            Self::Tls11 => "TLS 1.1",
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        })
    }
}

/// Resultado de probar una versión TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsVersionSupport {
    /// Versión probada.
    pub version: TlsVersion,
    /// `Some(true)` aceptada, `Some(false)` rechazada, `None` sin concluir.
    pub supported: Option<bool>,
    /// Suite de cifrado elegida por el servidor.
    pub cipher: Option<String>,
}

/// Certificado X.509 del servidor (el primero de la cadena).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// Sujeto.
    pub subject: String,
    /// Emisor.
    pub issuer: String,
    /// Nombres alternativos (DNS e IP).
    pub sans: Vec<String>,
    /// Número de serie en hexadecimal.
    pub serial: String,
    /// Inicio de validez.
    pub not_before: DateTime<Utc>,
    /// Fin de validez.
    pub not_after: DateTime<Utc>,
    /// Algoritmo de firma (`sha256WithRSAEncryption`, …).
    pub signature_algorithm: String,
    /// Algoritmo de la clave pública (`RSA`, `EC`, `Ed25519`…).
    pub key_algorithm: String,
    /// Tamaño de la clave en bits, si se conoce.
    pub key_bits: Option<u32>,
    /// Sujeto e emisor coinciden (autofirmado).
    pub self_signed: bool,
}

/// Resultado del análisis TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// Resultado por versión.
    pub versions: Vec<TlsVersionSupport>,
    /// Certificado del servidor.
    pub certificate: Option<CertificateInfo>,
}

impl TlsInfo {
    /// Versiones aceptadas por el servidor.
    pub fn supported(&self) -> impl Iterator<Item = &TlsVersionSupport> {
        self.versions.iter().filter(|v| v.supported == Some(true))
    }
}

/// Resultado del análisis DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsInfo {
    /// Respuesta a `version.bind` (CHAOS TXT), si el servidor la revela.
    pub version_bind: Option<String>,
    /// El servidor anuncia recursión (flag RA).
    pub recursion_available: bool,
    /// Resolvió un nombre externo con recursión: resolvedor abierto si es accesible desde fuera.
    pub recursive_answer: bool,
}

/// Resultado del escaneo de un puerto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortResult {
    /// Número de puerto.
    pub port: u16,
    /// Protocolo de transporte.
    pub protocol: Protocol,
    /// Estado observado.
    pub state: PortState,
    /// Latencia de la conexión en milisegundos, si se midió.
    pub latency_ms: Option<u32>,
    /// Servicio identificado (fase de detección de servicios).
    pub service: Option<Service>,
    /// Análisis HTTP (fase de protocolos).
    #[serde(default)]
    pub http: Option<HttpInfo>,
    /// Análisis TLS (fase de protocolos).
    #[serde(default)]
    pub tls: Option<TlsInfo>,
    /// Análisis DNS (fase de protocolos).
    #[serde(default)]
    pub dns: Option<DnsInfo>,
}

impl PortResult {
    /// Puerto abierto sin análisis adicionales.
    #[must_use]
    pub const fn open(port: u16, latency_ms: Option<u32>) -> Self {
        Self {
            port,
            protocol: Protocol::Tcp,
            state: PortState::Open,
            latency_ms,
            service: None,
            http: None,
            tls: None,
            dns: None,
        }
    }
}

/// Recuento de puertos por estado.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSummary {
    /// Sondas concluidas.
    pub scanned: u32,
    /// Abiertos.
    pub open: u32,
    /// Cerrados (RST).
    pub closed: u32,
    /// Filtrados (sin respuesta) o inalcanzables.
    pub filtered: u32,
    /// Sondas fallidas por errores locales.
    pub errors: u32,
}

/// Host analizado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// Dirección IPv4.
    pub ip: Ipv4Addr,
    /// Estado de disponibilidad.
    pub status: HostStatus,
    /// Evidencia de actividad, si el host está activo.
    pub up_reason: Option<UpReason>,
    /// Indica si es el gateway por defecto de este equipo.
    #[serde(default)]
    pub is_gateway: bool,
    /// Dirección MAC (solo en la red local).
    pub mac: Option<MacAddress>,
    /// Fabricante según el OUI.
    pub vendor: Option<String>,
    /// Nombre de host, si se resolvió.
    pub hostname: Option<String>,
    /// Puertos **abiertos** (el resto se resume en `port_summary`).
    pub ports: Vec<PortResult>,
    /// Recuento del escaneo de puertos, si se ejecutó.
    #[serde(default)]
    pub port_summary: Option<PortSummary>,
}

impl Host {
    /// Host sin datos todavía, con el estado indicado.
    #[must_use]
    pub const fn new(ip: Ipv4Addr, status: HostStatus) -> Self {
        Self {
            ip,
            status,
            up_reason: None,
            is_gateway: false,
            mac: None,
            vendor: None,
            hostname: None,
            ports: Vec::new(),
            port_summary: None,
        }
    }
}

/// Interfaz de red IPv4 de este equipo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    /// Nombre del sistema (`eth0`, `wlan0`, …).
    pub name: String,
    /// Dirección IPv4 asignada.
    pub ip: Ipv4Addr,
    /// Red a la que pertenece la dirección.
    pub network: Ipv4Net,
    /// Dirección MAC, si el sistema la expone.
    pub mac: Option<MacAddress>,
    /// Estado operativo activo.
    pub is_up: bool,
    /// Interfaz de loopback.
    pub is_loopback: bool,
}

/// Gateway por defecto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    /// Dirección del gateway.
    pub ip: Ipv4Addr,
    /// Interfaz por la que se alcanza.
    pub interface: String,
}

/// Contexto de red local en el momento de la operación.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkContext {
    /// Interfaces IPv4.
    pub interfaces: Vec<NetworkInterface>,
    /// Gateway por defecto, si se pudo determinar.
    pub gateway: Option<Gateway>,
}

impl NetworkContext {
    /// Interfaz cuya dirección es exactamente `ip`.
    #[must_use]
    pub fn interface_with_ip(&self, ip: Ipv4Addr) -> Option<&NetworkInterface> {
        self.interfaces.iter().find(|iface| iface.ip == ip)
    }

    /// Interfaz (no loopback) conectada directamente a la red que contiene `ip`.
    #[must_use]
    pub fn interface_for(&self, ip: Ipv4Addr) -> Option<&NetworkInterface> {
        self.interfaces
            .iter()
            .find(|iface| !iface.is_loopback && iface.network.contains(&ip))
    }
}

/// Severidad de un hallazgo (ordenada de menor a mayor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informativo.
    Info,
    /// Bajo.
    Low,
    /// Medio.
    Medium,
    /// Alto.
    High,
    /// Crítico.
    Critical,
}

impl Severity {
    /// Todas las severidades, de mayor a menor.
    pub const DESCENDING: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    /// Etiqueta en español.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "Informativo",
            Self::Low => "Bajo",
            Self::Medium => "Medio",
            Self::High => "Alto",
            Self::Critical => "Crítico",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Grado de certeza de un hallazgo.
///
/// Una coincidencia de versión con un CVE es como mucho [`FindingStatus::Potential`]:
/// nunca se declara confirmada solo por la versión.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Verificado con evidencia directa no intrusiva (p. ej. TLS 1.0 negociado).
    Confirmed,
    /// Indicio que requiere verificación manual (p. ej. versión en rango de un CVE).
    Potential,
    /// Dato de contexto, sin riesgo asociado.
    Informational,
}

impl FindingStatus {
    /// Etiqueta en español.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmado",
            Self::Potential => "potencial",
            Self::Informational => "informativo",
        }
    }
}

/// Evidencia que respalda un hallazgo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Módulo o sonda que la obtuvo (`tls`, `http-headers`, …).
    pub source: String,
    /// Detalle observable (cabecera, banner, versión negociada…).
    pub detail: String,
}

/// Hallazgo de seguridad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Identificador estable de la regla (`NH-TLS-001`, …).
    pub id: String,
    /// Título breve.
    pub title: String,
    /// Descripción del problema.
    pub description: String,
    /// Severidad.
    pub severity: Severity,
    /// Grado de certeza.
    pub status: FindingStatus,
    /// Host afectado.
    pub host: Ipv4Addr,
    /// Puerto afectado, si aplica.
    pub port: Option<u16>,
    /// Evidencias.
    pub evidence: Vec<Evidence>,
    /// CVE relacionados (correlación informativa).
    pub cves: Vec<String>,
    /// Recomendación de mitigación.
    pub recommendation: String,
}

/// Versión del formato de [`ScanReport`]. Se incrementa ante cambios incompatibles.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Resultado completo de una operación.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Versión del formato del informe.
    #[serde(default)]
    pub schema_version: u32,
    /// Versión de NetHunter que generó el informe.
    pub tool_version: String,
    /// Comando que originó la operación (`scan`, `audit`…).
    #[serde(default)]
    pub command: String,
    /// Objetivos solicitados, tal como se validaron.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Inicio de la operación.
    pub started_at: DateTime<Utc>,
    /// Fin de la operación.
    pub finished_at: DateTime<Utc>,
    /// `true` si el usuario canceló la operación: los resultados son parciales.
    pub interrupted: bool,
    /// Etapas ejecutadas.
    pub stages: Vec<Stage>,
    /// Interfaces y gateway de este equipo.
    pub network: NetworkContext,
    /// Hosts sondeados (activos o no).
    pub hosts_probed: usize,
    /// Puertos por host del plan (0 si no hubo escaneo de puertos).
    #[serde(default)]
    pub ports_per_host: usize,
    /// Hosts activos o indeterminados; los inactivos se omiten.
    pub hosts: Vec<Host>,
    /// Hallazgos de seguridad, de mayor a menor severidad.
    pub findings: Vec<Finding>,
    /// Avisos sobre limitaciones del entorno o resultados incompletos.
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Duración de la operación en segundos.
    #[must_use]
    pub fn duration_secs(&self) -> f64 {
        let millis = (self.finished_at - self.started_at).num_milliseconds();
        // Las duraciones reales están muy lejos del límite de precisión de f64.
        #[allow(clippy::cast_precision_loss)]
        let secs = millis.max(0) as f64 / 1_000.0;
        secs
    }

    /// Hosts con estado activo.
    pub fn hosts_up(&self) -> impl Iterator<Item = &Host> {
        self.hosts.iter().filter(|h| h.status == HostStatus::Up)
    }

    /// Total de puertos abiertos.
    #[must_use]
    pub fn open_port_count(&self) -> usize {
        self.hosts.iter().map(|h| h.ports.len()).sum()
    }

    /// Número de hallazgos de la severidad indicada.
    #[must_use]
    pub fn count_severity(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parse_y_display() {
        let mac: MacAddress = "AA-bb-CC-01-02-03".parse().unwrap();
        assert_eq!(mac.to_string(), "aa:bb:cc:01:02:03");
        assert_eq!(mac.oui(), [0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn mac_invalida() {
        for s in [
            "",
            "aa:bb:cc",
            "aa:bb:cc:dd:ee:ff:00",
            "zz:bb:cc:dd:ee:ff",
            "a:bb:cc:dd:ee:ff",
        ] {
            assert!(s.parse::<MacAddress>().is_err(), "{s}");
        }
    }

    #[test]
    fn mac_administrada_localmente() {
        assert!(
            "46:91:80:68:7e:e4"
                .parse::<MacAddress>()
                .unwrap()
                .is_locally_administered()
        );
        assert!(
            !"48:22:54:7f:08:58"
                .parse::<MacAddress>()
                .unwrap()
                .is_locally_administered()
        );
        assert!(MacAddress::new([0; 6]).is_zero());
    }

    fn interfaz(name: &str, cidr: &str, ip: &str, loopback: bool) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            ip: ip.parse().unwrap(),
            network: cidr.parse().unwrap(),
            mac: None,
            is_up: true,
            is_loopback: loopback,
        }
    }

    #[test]
    fn contexto_localiza_interfaces() {
        let ctx = NetworkContext {
            interfaces: vec![
                interfaz("lo", "127.0.0.0/8", "127.0.0.1", true),
                interfaz("eth0", "192.168.1.0/24", "192.168.1.100", false),
            ],
            gateway: None,
        };
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            ctx.interface_with_ip(ip("192.168.1.100"))
                .map(|i| i.name.as_str()),
            Some("eth0")
        );
        assert_eq!(
            ctx.interface_for(ip("192.168.1.7"))
                .map(|i| i.name.as_str()),
            Some("eth0")
        );
        assert!(
            ctx.interface_for(ip("127.0.0.5")).is_none(),
            "loopback no es red local"
        );
        assert!(ctx.interface_for(ip("10.0.0.1")).is_none());
    }

    #[test]
    fn serializa_interfaz_con_red_como_texto() {
        let json =
            serde_json::to_value(interfaz("eth0", "10.0.0.0/24", "10.0.0.2", false)).unwrap();
        assert_eq!(json["network"], "10.0.0.0/24");
    }

    #[test]
    fn ida_y_vuelta_json() {
        let mut host = Host::new(Ipv4Addr::new(10, 0, 0, 1), HostStatus::Up);
        host.mac = Some(MacAddress::new([0xaa, 0, 0, 0, 0, 1]));
        host.ports.push(PortResult::open(443, None));
        let json = serde_json::to_string(&host).unwrap();
        let back: Host = serde_json::from_str(&json).unwrap();
        assert_eq!(back, host);
        assert!(serde_json::from_str::<Confidence>("101").is_err());
    }

    #[test]
    fn confianza_acotada() {
        assert_eq!(Confidence::new(100).map(Confidence::value), Some(100));
        assert!(Confidence::new(101).is_none());
    }

    #[test]
    fn severidad_ordenada() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn serializa_host() {
        let mut host = Host::new(Ipv4Addr::new(192, 168, 1, 1), HostStatus::Up);
        host.up_reason = Some(UpReason::TcpOpen { port: 22 });
        host.mac = Some(MacAddress::new([0, 1, 2, 3, 4, 5]));
        host.ports.push(PortResult::open(22, Some(3)));
        let json = serde_json::to_value(&host).unwrap();
        assert_eq!(json["ip"], "192.168.1.1");
        assert_eq!(json["up_reason"]["kind"], "tcp_open");
        assert_eq!(json["up_reason"]["port"], 22);
        assert_eq!(json["mac"], "00:01:02:03:04:05");
        assert_eq!(json["ports"][0]["state"], "open");
    }
}
