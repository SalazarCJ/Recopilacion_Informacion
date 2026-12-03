//! Conocimiento estático por puerto: servicio habitual, uso de TLS y sonda permitida.

/// Sonda que puede enviarse a un puerto sin banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    /// No enviar nada: solo se lee el banner (protocolos binarios o con efectos).
    None,
    /// `GET <ruta>` HTTP/1.1.
    Http(&'static str),
    /// `PING` de Redis.
    Redis,
    /// `SSLRequest` de PostgreSQL (8 bytes; el servidor responde `S` o `N`).
    Postgres,
    /// `version` de Memcached.
    Memcached,
}

/// Servicio habitual de un puerto.
#[must_use]
pub const fn service_for_port(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 587 => "smtp",
        465 => "smtps",
        53 => "domain",
        80 | 81 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8086 | 8181 | 8880 | 8888 | 9000
        | 9090 => "http",
        443 | 4443 | 8443 | 9443 => "https",
        88 => "kerberos",
        110 => "pop3",
        995 => "pop3s",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        993 => "imaps",
        389 | 3268 => "ldap",
        636 | 3269 => "ldaps",
        445 => "microsoft-ds",
        515 => "printer",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        873 => "rsync",
        990 => "ftps",
        1080 => "socks",
        1194 => "openvpn",
        1433 => "ms-sql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        8883 => "mqtts",
        2049 => "nfs",
        2181 => "zookeeper",
        2375 => "docker",
        2376 => "docker-tls",
        2379 | 2380 => "etcd",
        3128 | 8118 => "http-proxy",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5060 => "sip",
        5061 => "sips",
        5432 => "postgresql",
        5672 => "amqp",
        15672 => "rabbitmq-mgmt",
        5900 | 5901 => "vnc",
        5984 => "couchdb",
        5985 => "wsman",
        5986 => "wsmans",
        6379 => "redis",
        6443 => "kubernetes-api",
        6667 => "irc",
        7001 => "weblogic",
        7547 => "cwmp",
        8009 => "ajp13",
        8291 => "mikrotik-winbox",
        9092 => "kafka",
        9100 => "jetdirect",
        9200 | 9300 => "elasticsearch",
        10250 => "kubelet",
        11211 => "memcached",
        27017 => "mongodb",
        502 => "modbus",
        102 => "s7comm",
        20000 => "dnp3",
        44818 => "ethernet-ip",
        _ => return None,
    })
}

/// Puertos donde se espera TLS desde el primer byte.
#[must_use]
pub const fn is_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465
            | 636
            | 853
            | 989
            | 990
            | 992
            | 993
            | 995
            | 2376
            | 3269
            | 4443
            | 5061
            | 5986
            | 6443
            | 8443
            | 8883
            | 9443
            | 10250
    )
}

/// Indica si tras TLS se espera HTTP.
#[must_use]
pub const fn is_https_port(port: u16) -> bool {
    matches!(port, 443 | 2376 | 4443 | 5986 | 6443 | 8443 | 9443 | 10250)
}

/// Sonda permitida para un puerto sin banner.
///
/// Por seguridad no se envía nada a impresoras (escribirían la sonda en papel), a
/// protocolos industriales ni a protocolos binarios en los que una petición HTTP solo
/// produciría errores en el servidor.
#[must_use]
pub const fn probe_for(port: u16) -> ProbeKind {
    match port {
        6379 => ProbeKind::Redis,
        5432 => ProbeKind::Postgres,
        11211 => ProbeKind::Memcached,
        2375 => ProbeKind::Http("/version"),
        // Impresión, industrial, Windows, bases de datos binarias, DNS, VPN, Kerberos…
        9100..=9103
        | 515
        | 102
        | 502
        | 20000
        | 44818
        | 47808
        | 53
        | 88
        | 111
        | 135
        | 139
        | 445
        | 1433
        | 1521
        | 1723
        | 2049
        | 3389
        | 27017
        | 5060
        | 1194
        | 5672
        | 9092
        | 2181
        | 1883
        | 23
        | 21
        | 22
        | 25
        | 110
        | 143
        | 587
        | 3306
        | 5900
        | 5901
        | 8291
        | 9300
        | 873
        | 548 => ProbeKind::None,
        _ => ProbeKind::Http("/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impresoras_e_industrial_sin_sonda() {
        for port in [9100, 515, 502, 102, 44818, 20000] {
            assert_eq!(probe_for(port), ProbeKind::None, "{port}");
        }
    }

    #[test]
    fn sondas_especificas() {
        assert_eq!(probe_for(6379), ProbeKind::Redis);
        assert_eq!(probe_for(2375), ProbeKind::Http("/version"));
        assert_eq!(probe_for(31337), ProbeKind::Http("/"));
    }

    #[test]
    fn puertos_tls_y_nombres() {
        assert!(is_tls_port(443) && is_https_port(443));
        assert!(is_tls_port(993) && !is_https_port(993));
        assert!(!is_tls_port(80));
        assert_eq!(service_for_port(22), Some("ssh"));
        assert_eq!(service_for_port(31337), None);
    }
}
