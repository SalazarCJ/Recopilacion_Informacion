//! Pruebas de seguridad y robustez:
//!
//! 1. Los parsers de datos no confiables (objetivos, puertos, alcance, MAC, OUI, HTTP, TLS,
//!    DNS, banners, certificados, catálogo) nunca entran en pánico ante entradas aleatorias
//!    o malformadas (fuzzing determinista, sin dependencias).
//! 2. Servidores hostiles (flujo infinito, silencio, basura binaria) no bloquean ni agotan
//!    memoria: se respetan los límites de tiempo y tamaño.
//! 3. La política de alcance no se puede eludir.
//!
//! Todo el tráfico va a servidores creados por la propia prueba en 127.0.0.1.

#![allow(clippy::expect_used)]

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, Instant};

use nethunter::core::model::{Host, HostStatus, MacAddress, PortResult};
use nethunter::core::{Progress, ScanConfig, Scope, TargetSpec};
use nethunter::fingerprint::{identify_services, signatures};
use nethunter::protocols::{dns, http, io, tls};
use nethunter::security::catalog::Catalog;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Generador pseudoaleatorio determinista (xorshift64*), reproducible entre ejecuciones.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = usize::try_from(self.next() % (max as u64 + 1)).unwrap_or(0);
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }

    /// Texto con mayor probabilidad de caracteres relevantes para los parsers.
    fn text(&mut self, alphabet: &[u8], max: usize) -> String {
        let len = usize::try_from(self.next() % (max as u64 + 1)).unwrap_or(0);
        (0..len)
            .map(|_| {
                let i = usize::try_from(self.next() % alphabet.len() as u64).unwrap_or(0);
                char::from(alphabet[i])
            })
            .collect()
    }

    /// Muta una entrada válida: cambia, inserta o trunca bytes.
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        for _ in 0..1 + self.next() % 8 {
            if data.is_empty() {
                break;
            }
            let pos = usize::try_from(self.next() % data.len() as u64).unwrap_or(0);
            match self.next() % 3 {
                0 => data[pos] = self.next().to_le_bytes()[0],
                1 => data.insert(pos, self.next().to_le_bytes()[0]),
                _ => data.truncate(pos),
            }
        }
        data
    }
}

const ITERATIONS: usize = 5_000;

#[test]
fn parsers_de_texto_no_entran_en_panico() {
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    let target_chars = b"0123456789./-, :abcdefx";
    let port_chars = b"0123456789,- ";
    for _ in 0..ITERATIONS {
        let _ = TargetSpec::parse(&rng.text(target_chars, 40));
        let _ = nethunter::core::PortList::parse(&rng.text(port_chars, 40));
        let _ = rng
            .text(b"0123456789abcdefABCDEF:-", 24)
            .parse::<MacAddress>();
        let _ = Scope::parse(Path::new("fuzz"), &rng.text(target_chars, 200));
        let _ = nethunter::security::version::compare(
            &rng.text(b"0123456789.pab-", 12),
            &rng.text(b"0123456789.pab-", 12),
        );
        let _ = Catalog::parse(&String::from_utf8_lossy(&rng.bytes(200)));
        let _ = nethunter::discovery::interfaces::parse_route_table(
            &rng.text(b"0123456789ABCDEF \t\neth", 300),
        );
        let _ =
            nethunter::discovery::arp::parse_arp_table(&rng.text(b"0123456789abcdef:.x \n", 300));
    }
}

#[test]
fn parsers_binarios_no_entran_en_panico() {
    let mut rng = Rng(0x5EED_1234_ABCD_0002);
    let http_seed =
        b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-A: b\r\n\r\n<title>t</title>".to_vec();
    let mut dns_seed = dns::build_query(1, "version.bind", 16, 3, false);
    dns_seed[4] |= 0x80;
    let tls_seed = tls::client_hello(nethunter::core::model::TlsVersion::Tls12, [1; 32]);
    let cert = include_bytes!("data/test-cert.der").to_vec();
    let mysql_seed = [&[0x0a_u8, 0, 0, 0, 0x0a][..], b"8.0.36\0xxxx"].concat();

    for _ in 0..ITERATIONS {
        let random = rng.bytes(512);
        let _ = http::parse_response(&random);
        let _ = http::parse_response(&rng.mutate(&http_seed));
        let _ = http::extract_title(&random);
        let _ = dns::parse_reply(&random);
        let _ = dns::parse_reply(&rng.mutate(&dns_seed));
        let _ = tls::parse_server_reply(&random);
        let _ = tls::parse_server_reply(&rng.mutate(&tls_seed));
        let _ = tls::parse_certificate(&rng.mutate(&cert));
        let _ = signatures::from_banner(21, &random);
        let _ = signatures::from_banner(3306, &rng.mutate(&mysql_seed));
        let sanitized = io::sanitize(&random, 64);
        assert!(sanitized.chars().count() <= 65);
        assert!(
            !sanitized.chars().any(|c| c.is_control()),
            "control en {sanitized:?}"
        );
    }
}

async fn hostile_server(behaviour: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                match behaviour {
                    // Flujo infinito: intenta agotar memoria.
                    "flood" => {
                        let chunk = vec![b'A'; 64 * 1024];
                        while sock.write_all(&chunk).await.is_ok() {}
                    }
                    // Acepta y nunca responde (slowloris inverso).
                    "silent" => {
                        let mut buf = [0u8; 1024];
                        while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                    }
                    // Secuencias de escape de terminal y bytes binarios.
                    _ => {
                        let _ = sock
                            .write_all(b"220 \x1b[2J\x1b]0;pwned\x07\x00\xff\xfe malicioso\r\n")
                            .await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            });
        }
    });
    port
}

async fn identify_one(
    port: u16,
    timeout_ms: u64,
) -> (Option<nethunter::core::model::Service>, Duration) {
    let mut host = Host::new(Ipv4Addr::LOCALHOST, HostStatus::Up);
    host.ports.push(PortResult::open(port, None));
    let mut hosts = vec![host];
    let config = ScanConfig::new(8, timeout_ms, 1_000, 8).expect("config");
    let start = Instant::now();
    identify_services(
        &mut hosts,
        &config,
        &CancellationToken::new(),
        &Progress::new(),
    )
    .await;
    (hosts[0].ports[0].service.clone(), start.elapsed())
}

#[tokio::test]
async fn servidor_que_inunda_no_agota_memoria() {
    let port = hostile_server("flood").await;
    let (service, elapsed) = identify_one(port, 1_000).await;
    let banner = service.and_then(|s| s.banner).unwrap_or_default();
    assert!(
        banner.chars().count() <= signatures::BANNER_MAX + 1,
        "banner sin truncar"
    );
    assert!(elapsed < Duration::from_secs(10), "tardó {elapsed:?}");
}

#[tokio::test]
async fn servidor_silencioso_respeta_los_timeouts() {
    let port = hostile_server("silent").await;
    let (_, elapsed) = identify_one(port, 500).await;
    // Banner + sonda + comprobación TLS: unos pocos timeouts, nunca indefinido.
    assert!(elapsed < Duration::from_secs(6), "tardó {elapsed:?}");
}

#[tokio::test]
async fn banner_con_secuencias_de_escape_se_neutraliza() {
    let port = hostile_server("escape").await;
    let (service, _) = identify_one(port, 1_000).await;
    let banner = service.and_then(|s| s.banner).expect("banner");
    assert!(
        !banner.contains('\x1b') && !banner.contains('\x07') && !banner.contains('\0'),
        "{banner:?}"
    );
}

#[test]
fn el_alcance_no_se_puede_eludir() {
    let everything = Scope::parse(Path::new("todo.txt"), "0.0.0.0/0").expect("alcance");
    let private = Scope::private_networks();
    // Rangos que cruzan hacia redes prohibidas, aunque empiecen en una permitida.
    for target in [
        "223.255.255.250-224.0.0.5",
        "239.255.255.255",
        "0.0.0.0/0",
        "255.255.255.255",
    ] {
        let spec = TargetSpec::parse(target).expect("objetivo");
        assert!(
            everything.authorize(&spec).is_err(),
            "{target} debería rechazarse"
        );
    }
    // Rangos que salen de la red privada.
    for target in [
        "192.168.255.255-192.169.0.0",
        "10.255.255.255-11.0.0.0",
        "172.16.0.0/11",
    ] {
        let spec = TargetSpec::parse(target).expect("objetivo");
        assert!(
            private.authorize(&spec).is_err(),
            "{target} debería rechazarse"
        );
    }
    // Normalizar CIDR con bits de host no amplía el alcance: 10.1.2.3/8 → 10.0.0.0/8.
    let spec = TargetSpec::parse("10.1.2.3/8").expect("objetivo");
    assert!(private.authorize(&spec).is_ok());
    let spec = TargetSpec::parse("11.1.2.3/7").expect("objetivo");
    assert!(
        private.authorize(&spec).is_err(),
        "10.0.0.0/7 incluye 11.0.0.0/8"
    );
}

#[test]
fn catalogo_embebido_coherente() {
    let catalog = Catalog::embedded().expect("catálogo");
    assert!(!catalog.is_empty());
}
