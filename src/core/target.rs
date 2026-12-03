//! Objetivos de escaneo: parseo, validación y expansión de direcciones IPv4.
//!
//! Formatos admitidos:
//!
//! | Formato              | Ejemplo                          |
//! |----------------------|----------------------------------|
//! | Dirección            | `192.168.1.10`                   |
//! | Red CIDR             | `192.168.1.0/24`                 |
//! | Rango (último octeto)| `192.168.1.10-20`                |
//! | Rango completo       | `192.168.1.250-192.168.2.5`      |
//!
//! IPv6 y nombres de host se rechazan con un mensaje explícito (fuera del alcance actual).

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use ipnet::Ipv4Net;
use serde::{Serialize, Serializer};

use super::error::{NetHunterError, Result};

/// Intervalo cerrado `[start, end]` de direcciones IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Interval {
    start: u32,
    end: u32,
}

impl Ipv4Interval {
    /// Crea un intervalo; devuelve `None` si `end < start`.
    #[must_use]
    pub fn new(start: Ipv4Addr, end: Ipv4Addr) -> Option<Self> {
        let (start, end) = (u32::from(start), u32::from(end));
        (start <= end).then_some(Self { start, end })
    }

    /// Intervalo que cubre una red CIDR completa. Pensado para constantes;
    /// un prefijo mayor que 32 se trata como 32.
    #[must_use]
    pub const fn cidr(octets: [u8; 4], prefix: u8) -> Self {
        let base = u32::from_be_bytes(octets);
        let host_bits = if prefix >= 32 { 0 } else { 32 - prefix as u32 };
        let host_mask = if host_bits == 32 {
            u32::MAX
        } else {
            (1u32 << host_bits) - 1
        };
        Self {
            start: base & !host_mask,
            end: (base & !host_mask) | host_mask,
        }
    }

    /// Primera dirección del intervalo.
    #[must_use]
    pub fn start(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.start)
    }

    /// Última dirección del intervalo.
    #[must_use]
    pub fn end(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.end)
    }

    /// Número de direcciones del intervalo (siempre ≥ 1).
    #[must_use]
    pub fn len(&self) -> u64 {
        u64::from(self.end - self.start) + 1
    }

    /// Un intervalo nunca está vacío; existe por coherencia con [`Self::len`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Indica si la dirección pertenece al intervalo.
    #[must_use]
    pub fn contains_addr(&self, ip: Ipv4Addr) -> bool {
        (self.start..=self.end).contains(&u32::from(ip))
    }

    /// Indica si `other` está completamente dentro de este intervalo.
    #[must_use]
    pub const fn contains(&self, other: &Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// Indica si ambos intervalos comparten al menos una dirección.
    #[must_use]
    pub const fn intersects(&self, other: &Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Une intervalos solapados o contiguos y los devuelve ordenados.
    #[must_use]
    pub fn merge(mut intervals: Vec<Self>) -> Vec<Self> {
        intervals.sort_unstable();
        let mut merged: Vec<Self> = Vec::with_capacity(intervals.len());
        for next in intervals {
            match merged.last_mut() {
                Some(last) if u64::from(next.start) <= u64::from(last.end) + 1 => {
                    last.end = last.end.max(next.end);
                }
                _ => merged.push(next),
            }
        }
        merged
    }
}

/// Un objetivo validado, tal como lo expresó el usuario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    /// Una única dirección.
    Address(Ipv4Addr),
    /// Una red CIDR (normalizada: sin bits de host).
    Network(Ipv4Net),
    /// Un rango arbitrario de direcciones.
    Range(Ipv4Interval),
}

impl TargetSpec {
    /// Parsea y valida un objetivo.
    ///
    /// # Errors
    ///
    /// Devuelve [`NetHunterError::InvalidTarget`] si el texto no es una dirección IPv4,
    /// red CIDR o rango válido.
    pub fn parse(input: &str) -> Result<Self> {
        let text = input.trim();
        if text.is_empty() {
            return Err(NetHunterError::invalid_target(
                input,
                "el objetivo está vacío",
            ));
        }
        if let Some((addr, prefix)) = text.split_once('/') {
            return parse_network(input, addr, prefix);
        }
        if let Some((start, end)) = text.split_once('-') {
            return parse_range(input, start, end);
        }
        parse_ipv4(input, text).map(Self::Address)
    }

    /// Intervalo completo que abarca el objetivo (incluye red y difusión en CIDR).
    #[must_use]
    pub fn interval(&self) -> Ipv4Interval {
        match self {
            Self::Address(ip) => Ipv4Interval::cidr(ip.octets(), 32),
            Self::Network(net) => Ipv4Interval::cidr(net.network().octets(), net.prefix_len()),
            Self::Range(range) => *range,
        }
    }

    /// Límites `(primero, último)` de las direcciones escaneables.
    ///
    /// En redes con prefijo menor que /31 se excluyen la dirección de red y la de difusión.
    fn host_bounds(&self) -> (u32, u32) {
        let Ipv4Interval { start, end } = self.interval();
        match self {
            Self::Network(net) if net.prefix_len() < 31 => (start + 1, end - 1),
            _ => (start, end),
        }
    }

    /// Número de hosts escaneables del objetivo.
    #[must_use]
    pub fn host_count(&self) -> u64 {
        let (first, last) = self.host_bounds();
        u64::from(last - first) + 1
    }

    /// Itera sobre los hosts escaneables en orden ascendente, sin reservar memoria.
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let (first, last) = self.host_bounds();
        (first..=last).map(Ipv4Addr::from)
    }
}

impl FromStr for TargetSpec {
    type Err = NetHunterError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for TargetSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(ip) => write!(f, "{ip}"),
            Self::Network(net) => write!(f, "{net}"),
            Self::Range(range) => write!(f, "{}-{}", range.start(), range.end()),
        }
    }
}

impl Serialize for TargetSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Parsea una lista de objetivos (una entrada por elemento).
///
/// # Errors
///
/// Devuelve el primer [`NetHunterError::InvalidTarget`] encontrado.
pub fn parse_targets<S: AsRef<str>>(inputs: &[S]) -> Result<Vec<TargetSpec>> {
    inputs
        .iter()
        .map(|s| TargetSpec::parse(s.as_ref()))
        .collect()
}

/// Expande los objetivos a una lista ordenada y sin duplicados de hosts.
///
/// El límite `max_hosts` se comprueba **antes** de expandir, sumando los hosts de cada
/// objetivo sin deduplicar ni aplicar exclusiones (cota superior conservadora). Así una
/// entrada como `0.0.0.0/0` se rechaza sin reservar memoria.
///
/// # Errors
///
/// - [`NetHunterError::TooManyHosts`] si se supera `max_hosts`.
/// - [`NetHunterError::NoHostsLeft`] si las exclusiones eliminan todos los hosts.
pub fn expand_targets(
    targets: &[TargetSpec],
    excludes: &[TargetSpec],
    max_hosts: u32,
) -> Result<Vec<Ipv4Addr>> {
    let max = u64::from(max_hosts);
    let requested = targets
        .iter()
        .map(TargetSpec::host_count)
        .fold(0u64, u64::saturating_add);
    if requested > max {
        return Err(NetHunterError::TooManyHosts {
            count: requested,
            max,
        });
    }

    let excluded: Vec<Ipv4Interval> =
        Ipv4Interval::merge(excludes.iter().map(TargetSpec::interval).collect());
    let hosts: BTreeSet<Ipv4Addr> = targets
        .iter()
        .flat_map(TargetSpec::hosts)
        .filter(|ip| !excluded.iter().any(|range| range.contains_addr(*ip)))
        .collect();

    if hosts.is_empty() {
        return Err(NetHunterError::NoHostsLeft);
    }
    Ok(hosts.into_iter().collect())
}

fn parse_ipv4(input: &str, text: &str) -> Result<Ipv4Addr> {
    match text.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok(ip),
        Ok(IpAddr::V6(_)) => Err(NetHunterError::invalid_target(
            input,
            "IPv6 aún no está soportado",
        )),
        Err(_) => Err(NetHunterError::invalid_target(
            input,
            "no es una dirección IPv4 válida (los nombres de host aún no se admiten)",
        )),
    }
}

fn parse_network(input: &str, addr: &str, prefix: &str) -> Result<TargetSpec> {
    let ip = parse_ipv4(input, addr)?;
    let prefix: u8 = prefix
        .trim()
        .parse()
        .map_err(|_| NetHunterError::invalid_target(input, "el prefijo CIDR debe ser un número"))?;
    let net = Ipv4Net::new(ip, prefix).map_err(|_| {
        NetHunterError::invalid_target(input, "el prefijo CIDR debe estar entre 0 y 32")
    })?;
    Ok(TargetSpec::Network(net.trunc()))
}

fn parse_range(input: &str, start: &str, end: &str) -> Result<TargetSpec> {
    let start = parse_ipv4(input, start)?;
    let end = end.trim();
    let end = if end.contains('.') {
        parse_ipv4(input, end)?
    } else {
        let last: u8 = end.parse().map_err(|_| {
            NetHunterError::invalid_target(
                input,
                "el final del rango debe ser una IPv4 o un octeto (0-255)",
            )
        })?;
        let [a, b, c, _] = start.octets();
        Ipv4Addr::new(a, b, c, last)
    };
    Ipv4Interval::new(start, end)
        .map(TargetSpec::Range)
        .ok_or_else(|| {
            NetHunterError::invalid_target(input, "el final del rango es menor que el inicio")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parsea_direccion_simple() {
        let t = TargetSpec::parse(" 192.168.1.10 ").unwrap();
        assert_eq!(t, TargetSpec::Address(ip("192.168.1.10")));
        assert_eq!(t.host_count(), 1);
        assert_eq!(t.to_string(), "192.168.1.10");
    }

    #[test]
    fn parsea_y_normaliza_cidr() {
        let t = TargetSpec::parse("192.168.1.77/24").unwrap();
        assert_eq!(t.to_string(), "192.168.1.0/24");
        assert_eq!(t.host_count(), 254);
        let hosts: Vec<_> = t.hosts().collect();
        assert_eq!(hosts.first(), Some(&ip("192.168.1.1")));
        assert_eq!(hosts.last(), Some(&ip("192.168.1.254")));
    }

    #[test]
    fn cidr_31_y_32_incluyen_todas_las_direcciones() {
        assert_eq!(TargetSpec::parse("10.0.0.0/31").unwrap().host_count(), 2);
        assert_eq!(TargetSpec::parse("10.0.0.5/32").unwrap().host_count(), 1);
    }

    #[test]
    fn parsea_rangos() {
        let corto = TargetSpec::parse("10.0.0.10-20").unwrap();
        assert_eq!(corto.host_count(), 11);
        let largo = TargetSpec::parse("10.0.0.250-10.0.1.4").unwrap();
        assert_eq!(largo.host_count(), 11);
        assert_eq!(largo.to_string(), "10.0.0.250-10.0.1.4");
    }

    #[test]
    fn rechaza_entradas_invalidas() {
        for entrada in [
            "",
            "   ",
            "999.1.1.1",
            "10.0.0.1/33",
            "10.0.0.1/abc",
            "10.0.0.20-10",
            "10.0.0.1-300",
            "ejemplo.com",
            "010.0.0.1",
            "::1",
            "10.0.0.0/24/8",
        ] {
            assert!(
                matches!(
                    TargetSpec::parse(entrada),
                    Err(NetHunterError::InvalidTarget { .. })
                ),
                "debería rechazar «{entrada}»"
            );
        }
    }

    #[test]
    fn ipv6_tiene_mensaje_especifico() {
        let err = TargetSpec::parse("fe80::1").unwrap_err();
        assert!(err.to_string().contains("IPv6"));
    }

    #[test]
    fn expande_deduplica_y_ordena() {
        let targets = parse_targets(&["10.0.0.3", "10.0.0.1-3", "10.0.0.2"]).unwrap();
        let hosts = expand_targets(&targets, &[], 100).unwrap();
        assert_eq!(hosts, vec![ip("10.0.0.1"), ip("10.0.0.2"), ip("10.0.0.3")]);
    }

    #[test]
    fn aplica_exclusiones() {
        let targets = parse_targets(&["10.0.0.0/29"]).unwrap();
        let excludes = parse_targets(&["10.0.0.1", "10.0.0.4-6"]).unwrap();
        let hosts = expand_targets(&targets, &excludes, 100).unwrap();
        assert_eq!(hosts, vec![ip("10.0.0.2"), ip("10.0.0.3")]);
    }

    #[test]
    fn exclusion_total_es_error() {
        let targets = parse_targets(&["10.0.0.1"]).unwrap();
        let excludes = parse_targets(&["10.0.0.0/24"]).unwrap();
        assert!(matches!(
            expand_targets(&targets, &excludes, 100),
            Err(NetHunterError::NoHostsLeft)
        ));
    }

    #[test]
    fn limite_de_hosts_se_comprueba_antes_de_expandir() {
        let targets = parse_targets(&["0.0.0.0/0"]).unwrap();
        let err = expand_targets(&targets, &[], 65_536).unwrap_err();
        assert!(matches!(
            err,
            NetHunterError::TooManyHosts { count, max: 65_536 } if count == (1u64 << 32) - 2
        ));
    }

    #[test]
    fn intervalos_se_fusionan() {
        let a = Ipv4Interval::cidr([10, 0, 0, 0], 25);
        let b = Ipv4Interval::cidr([10, 0, 0, 128], 25);
        let c = Ipv4Interval::cidr([10, 0, 2, 0], 24);
        let merged = Ipv4Interval::merge(vec![c, b, a]);
        assert_eq!(merged, vec![Ipv4Interval::cidr([10, 0, 0, 0], 24), c]);
    }

    #[test]
    fn intervalo_cidr_cero_cubre_todo() {
        let all = Ipv4Interval::cidr([1, 2, 3, 4], 0);
        assert_eq!(all.start(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(all.end(), Ipv4Addr::BROADCAST);
        assert_eq!(all.len(), 1u64 << 32);
    }
}
