//! Interfaces de red locales y gateway por defecto. No genera tráfico.
//!
//! - Interfaces: `if-addrs` (portátil).
//! - MAC de cada interfaz: `/sys/class/net/<nombre>/address` (Linux).
//! - Gateway: `/proc/net/route` (Linux). En otros sistemas queda sin determinar.

use std::net::Ipv4Addr;
use std::path::Path;

use if_addrs::IfAddr;
use ipnet::Ipv4Net;

use crate::core::error::Result;
use crate::core::model::{Gateway, MacAddress, NetworkContext, NetworkInterface};

const ROUTE_TABLE: &str = "/proc/net/route";
const SYS_CLASS_NET: &str = "/sys/class/net";
/// Flag `RTF_UP` de la tabla de rutas.
const RTF_UP: u16 = 0x1;
/// Flag `RTF_GATEWAY` de la tabla de rutas.
const RTF_GATEWAY: u16 = 0x2;

/// Enumera las interfaces IPv4 del sistema, con las de loopback al final.
///
/// # Errors
///
/// Error de E/S si el sistema no permite enumerar las interfaces.
pub fn list_interfaces() -> Result<Vec<NetworkInterface>> {
    let mut interfaces: Vec<NetworkInterface> = if_addrs::get_if_addrs()?
        .into_iter()
        .filter_map(|iface| {
            let IfAddr::V4(v4) = &iface.addr else {
                return None;
            };
            let (ip, prefix) = (v4.ip, v4.prefixlen);
            let network = Ipv4Net::new(ip, prefix).ok()?.trunc();
            Some(NetworkInterface {
                mac: read_interface_mac(&iface.name),
                is_up: iface.is_oper_up(),
                is_loopback: ip.is_loopback(),
                name: iface.name,
                ip,
                network,
            })
        })
        .collect();
    interfaces.sort_by(|a, b| (a.is_loopback, &a.name, a.ip).cmp(&(b.is_loopback, &b.name, b.ip)));
    Ok(interfaces)
}

/// Gateway por defecto con menor métrica, si el sistema lo expone.
#[must_use]
pub fn default_gateway() -> Option<Gateway> {
    std::fs::read_to_string(ROUTE_TABLE)
        .ok()
        .and_then(|table| parse_route_table(&table))
}

/// Interfaces y gateway; los fallos se registran en `warnings` en lugar de abortar.
pub fn network_context(warnings: &mut Vec<String>) -> NetworkContext {
    let interfaces = list_interfaces().unwrap_or_else(|err| {
        warnings.push(format!(
            "no se pudieron enumerar las interfaces de red: {err}"
        ));
        Vec::new()
    });
    let gateway = default_gateway();
    if gateway.is_none() {
        warnings.push(
            "no se pudo determinar el gateway por defecto (requiere Linux y una ruta por defecto)"
                .into(),
        );
    }
    NetworkContext {
        interfaces,
        gateway,
    }
}

/// Extrae la ruta por defecto de menor métrica del formato de `/proc/net/route`.
///
/// Las direcciones están en hexadecimal con el orden de bytes del host (little-endian).
#[must_use]
pub fn parse_route_table(content: &str) -> Option<Gateway> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [iface, destination, gateway, flags, _, _, metric, mask, ..] = fields[..] else {
                return None;
            };
            let flags = u16::from_str_radix(flags, 16).ok()?;
            let is_default = destination == "00000000" && mask == "00000000";
            let usable = flags & RTF_UP != 0 && flags & RTF_GATEWAY != 0;
            if !(is_default && usable) {
                return None;
            }
            let ip = Ipv4Addr::from(u32::from_str_radix(gateway, 16).ok()?.to_le_bytes());
            let metric: u32 = metric.parse().ok()?;
            Some((
                metric,
                Gateway {
                    ip,
                    interface: iface.to_owned(),
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

/// MAC de una interfaz según sysfs; `None` si no existe o es nula (loopback, túneles).
fn read_interface_mac(name: &str) -> Option<MacAddress> {
    // Los nombres los da el kernel, pero se descarta cualquier intento de salir del directorio.
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return None;
    }
    let path = Path::new(SYS_CLASS_NET).join(name).join("address");
    let mac: MacAddress = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
    (!mac.is_zero()).then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp4s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp4s0\t08080808\t0101A8C0\t0007\t0\t0\t100\tFFFFFFFF\t0\t0\t0
enp4s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn elige_la_ruta_por_defecto_de_menor_metrica() {
        let gw = parse_route_table(ROUTES).unwrap();
        assert_eq!(gw.ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(gw.interface, "enp4s0");
    }

    #[test]
    fn sin_ruta_por_defecto() {
        let solo_red_local = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                              eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n";
        assert!(parse_route_table(solo_red_local).is_none());
        assert!(parse_route_table("").is_none());
        assert!(parse_route_table("cabecera\nbasura sin campos\n").is_none());
    }

    #[test]
    fn ignora_rutas_inactivas() {
        let inactiva = "cabecera\neth0\t00000000\t0101A8C0\t0002\t0\t0\t0\t00000000\n";
        assert!(parse_route_table(inactiva).is_none());
    }

    #[test]
    fn enumera_loopback() {
        let interfaces = list_interfaces().unwrap();
        let lo = interfaces
            .iter()
            .find(|i| i.ip == Ipv4Addr::LOCALHOST)
            .expect("toda máquina tiene 127.0.0.1");
        assert!(lo.is_loopback);
        assert_eq!(lo.network.prefix_len(), 8);
        assert!(lo.mac.is_none());
        assert!(
            interfaces.last().is_some_and(|i| i.is_loopback),
            "loopback al final"
        );
    }

    #[test]
    fn mac_rechaza_nombres_peligrosos() {
        assert!(read_interface_mac("../../etc").is_none());
        assert!(read_interface_mac("").is_none());
    }
}
