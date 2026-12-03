//! Especificación de puertos TCP: listas explícitas, rangos y «top N».

use std::collections::BTreeSet;
use std::fmt;

use serde::Serialize;

use super::error::{NetHunterError, Result};

/// Puertos TCP ordenados por prioridad de escaneo.
///
/// Lista propia de NetHunter (no derivada de la base de frecuencias de Nmap): servicios
/// web, acceso remoto, correo, compartición de archivos, bases de datos, infraestructura
/// y gestión. Para `--top-ports N` mayor que esta lista se completa con los puertos
/// restantes en orden ascendente.
pub const PRIORITY_PORTS: &[u16] = &[
    // Web y acceso remoto
    80, 443, 22, 21, 23, 3389, 5900, 8080, 8443, 8000, 8008, 8081, 8888, 81, 3000, 5000,
    // Correo
    25, 587, 465, 110, 995, 143, 993, // Windows / compartición
    135, 139, 445, 2049, 111, 548, 873, 3260, // DNS, directorio y autenticación
    53, 389, 636, 88, 464, 3268, 3269, // Bases de datos y caches
    3306, 5432, 1433, 1521, 27017, 6379, 9200, 9300, 11211, 5984, 9042, 7000, 26257,
    // Mensajería y colas
    5672, 15672, 9092, 2181, 1883, 8883, 61616, // Contenedores, orquestación y gestión
    2375, 2376, 2379, 2380, 6443, 10250, 10255, 9090, 9100, 9443, 10000, 5985, 5986,
    // VPN, proxy y túneles
    1723, 1194, 1080, 3128, 8118, // Servidores de aplicaciones
    7001, 8009, 8086, 8181, 8880, 9000, 4848, 8161, // VoIP, multimedia e impresión
    5060, 5061, 554, 1720, 631, 515, // Dispositivos de red e IoT/industrial
    179, 7547, 8291, 2000, 102, 502, 20000, 44818, // Otros servicios habituales
    990, 992, 113, 119, 6000, 6667, 5800, 5901, 1025, 1026, 49152, 49153, 49154,
];

/// Puertos por defecto («top N») de los perfiles que escanean puertos.
pub const DEFAULT_TOP_PORTS: usize = 100;

/// Origen de una lista de puertos (para informes y trazabilidad).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PortSource {
    /// Lista escrita por el usuario, p. ej. `22,80,8000-8100`.
    Explicit(String),
    /// Los N puertos más relevantes según [`PRIORITY_PORTS`].
    Top(usize),
}

impl fmt::Display for PortSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Explicit(spec) => f.write_str(spec),
            Self::Top(n) => write!(f, "top {n}"),
        }
    }
}

/// Lista de puertos TCP no vacía, sin duplicados y sin el puerto 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortList {
    source: PortSource,
    ports: Vec<u16>,
}

impl PortList {
    /// Parsea una especificación como `22,80,443,8000-8100`. El resultado queda en orden
    /// ascendente.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidPorts`] ante elementos vacíos, no numéricos, el puerto 0,
    /// valores mayores que 65535 o rangos invertidos.
    pub fn parse(spec: &str) -> Result<Self> {
        let mut ports = BTreeSet::new();
        for item in spec.split(',').map(str::trim) {
            let (start, end) = match item.split_once('-') {
                Some((a, b)) => (parse_port(spec, a)?, parse_port(spec, b)?),
                None => {
                    let port = parse_port(spec, item)?;
                    (port, port)
                }
            };
            if end < start {
                return Err(NetHunterError::invalid_ports(
                    spec,
                    format!("el rango {item} está invertido"),
                ));
            }
            ports.extend(start..=end);
        }
        Ok(Self {
            source: PortSource::Explicit(spec.trim().to_owned()),
            ports: ports.into_iter().collect(),
        })
    }

    /// Los `n` puertos más relevantes, en orden de prioridad.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::InvalidPorts`] si `n` no está entre 1 y 65535.
    pub fn top(n: usize) -> Result<Self> {
        let max = usize::from(u16::MAX);
        if !(1..=max).contains(&n) {
            return Err(NetHunterError::invalid_ports(
                &n.to_string(),
                format!("--top-ports debe estar entre 1 y {max}"),
            ));
        }
        let mut seen = vec![false; max + 1];
        let mut ports = Vec::with_capacity(n);
        let candidates = PRIORITY_PORTS.iter().copied().chain(1..=u16::MAX);
        for port in candidates {
            if ports.len() == n {
                break;
            }
            let slot = &mut seen[usize::from(port)];
            if !*slot {
                *slot = true;
                ports.push(port);
            }
        }
        Ok(Self {
            source: PortSource::Top(n),
            ports,
        })
    }

    /// Puertos en el orden en que se escanearán.
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Origen de la lista.
    #[must_use]
    pub const fn source(&self) -> &PortSource {
        &self.source
    }

    /// Número de puertos.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ports.len()
    }

    /// Siempre `false`: una [`PortList`] nunca está vacía.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }
}

fn parse_port(spec: &str, text: &str) -> Result<u16> {
    let text = text.trim();
    if text.is_empty() {
        return Err(NetHunterError::invalid_ports(spec, "hay un elemento vacío"));
    }
    match text.parse::<u32>() {
        Ok(0) => Err(NetHunterError::invalid_ports(
            spec,
            "el puerto 0 no es válido",
        )),
        Ok(port) => u16::try_from(port).map_err(|_| {
            NetHunterError::invalid_ports(spec, format!("{port} supera el máximo (65535)"))
        }),
        Err(_) => Err(NetHunterError::invalid_ports(
            spec,
            format!("«{text}» no es un número de puerto"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lista_prioritaria_sin_duplicados_ni_cero() {
        let unicos: BTreeSet<_> = PRIORITY_PORTS.iter().collect();
        assert_eq!(unicos.len(), PRIORITY_PORTS.len());
        assert!(!PRIORITY_PORTS.contains(&0));
    }

    #[test]
    fn parsea_lista_y_rangos() {
        let list = PortList::parse("443, 22,80-82,22").unwrap();
        assert_eq!(list.ports(), &[22, 80, 81, 82, 443]);
        assert_eq!(
            list.source(),
            &PortSource::Explicit("443, 22,80-82,22".into())
        );
    }

    #[test]
    fn rango_completo() {
        assert_eq!(PortList::parse("1-65535").unwrap().len(), 65_535);
    }

    #[test]
    fn rechaza_especificaciones_invalidas() {
        for spec in ["", "0", "80,", "65536", "100-90", "http", "1-2-3", "-5"] {
            assert!(
                matches!(
                    PortList::parse(spec),
                    Err(NetHunterError::InvalidPorts { .. })
                ),
                "debería rechazar «{spec}»"
            );
        }
    }

    #[test]
    fn top_respeta_prioridad_y_completa() {
        let top3 = PortList::top(3).unwrap();
        assert_eq!(top3.ports(), &PRIORITY_PORTS[..3]);

        let n = PRIORITY_PORTS.len() + 10;
        let extendida = PortList::top(n).unwrap();
        assert_eq!(extendida.len(), n);
        let unicos: BTreeSet<_> = extendida.ports().iter().collect();
        assert_eq!(unicos.len(), n);
        assert_eq!(extendida.ports()[PRIORITY_PORTS.len()], 1);
    }

    #[test]
    fn top_todos_los_puertos() {
        assert_eq!(PortList::top(65_535).unwrap().len(), 65_535);
    }

    #[test]
    fn top_fuera_de_rango() {
        assert!(PortList::top(0).is_err());
        assert!(PortList::top(65_536).is_err());
    }
}
