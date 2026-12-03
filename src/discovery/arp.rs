//! Caché ARP del sistema (`/proc/net/arp`, Linux).
//!
//! Solo se **lee** la caché que el kernel ya mantiene: NetHunter no envía tramas ARP.
//! Las sondas TCP a hosts de la red local hacen que el kernel resuelva su MAC.

use std::net::Ipv4Addr;

use crate::core::model::MacAddress;

const ARP_TABLE: &str = "/proc/net/arp";
/// Flag `ATF_COM`: entrada completa (MAC resuelta).
const ATF_COM: u32 = 0x2;

/// Entrada completa de la caché ARP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    /// Dirección IPv4.
    pub ip: Ipv4Addr,
    /// Dirección MAC resuelta.
    pub mac: MacAddress,
    /// Interfaz en la que se aprendió.
    pub device: String,
}

/// Lee la caché ARP; `None` si el sistema no la expone (no Linux, sin permisos…).
#[must_use]
pub fn read_arp_table() -> Option<Vec<ArpEntry>> {
    std::fs::read_to_string(ARP_TABLE)
        .ok()
        .map(|table| parse_arp_table(&table))
}

/// Parsea el formato de `/proc/net/arp`, descartando entradas incompletas.
#[must_use]
pub fn parse_arp_table(content: &str) -> Vec<ArpEntry> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [ip, _hw_type, flags, mac, _mask, device, ..] = fields[..] else {
                return None;
            };
            let flags = u32::from_str_radix(flags.trim_start_matches("0x"), 16).ok()?;
            let mac: MacAddress = mac.parse().ok()?;
            if flags & ATF_COM == 0 || mac.is_zero() {
                return None;
            }
            Some(ArpEntry {
                ip: ip.parse().ok()?,
                mac,
                device: device.to_owned(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.103    0x1         0x2         46:91:80:68:7e:e4     *        enp4s0
192.168.1.1      0x1         0x2         48:22:54:7f:08:58     *        enp4s0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        enp4s0
172.17.0.2       0x1         0x6         02:42:ac:11:00:02     *        docker0
línea inválida
";

    #[test]
    fn parsea_entradas_completas() {
        let entries = parse_arp_table(TABLE);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(entries[1].mac.to_string(), "48:22:54:7f:08:58");
        assert_eq!(entries[2].device, "docker0");
    }

    #[test]
    fn descarta_incompletas_y_basura() {
        let entries = parse_arp_table(TABLE);
        assert!(
            entries
                .iter()
                .all(|e| e.ip != Ipv4Addr::new(192, 168, 1, 50))
        );
        assert!(parse_arp_table("").is_empty());
    }
}
