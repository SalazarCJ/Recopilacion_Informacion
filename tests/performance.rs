//! Pruebas de rendimiento sobre loopback: rendimiento del escáner, cumplimiento del límite
//! de velocidad, escala del planificador y cancelación rápida.
//!
//! Los umbrales son holgados para no fallar en máquinas lentas o en CI; lo que se verifica
//! es el orden de magnitud y, sobre todo, que el límite de velocidad se cumple.

#![allow(clippy::expect_used)]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use nethunter::core::engine::Stage;
use nethunter::core::target::parse_targets;
use nethunter::core::{Engine, PortList, Progress, ScanConfig, ScanRequest, Scope};
use nethunter::scanner::scan_ports;
use tokio_util::sync::CancellationToken;

fn ports(range: std::ops::Range<u16>) -> Vec<u16> {
    range.collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn rendimiento_en_loopback() {
    // 4 000 sondas a 20 000/s con 512 conexiones simultáneas.
    let config = ScanConfig::new(512, 1_000, 20_000, 16).expect("config");
    let hosts = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
    let list = ports(20_000..22_000);
    let start = Instant::now();
    let outcome = scan_ports(
        &hosts,
        &list,
        &config,
        &CancellationToken::new(),
        &Progress::new(),
    )
    .await;
    let elapsed = start.elapsed();
    let probes: u32 = outcome.hosts.values().map(|h| h.summary.scanned).sum();
    assert_eq!(probes, 4_000);
    assert!(
        elapsed < Duration::from_secs(5),
        "4 000 sondas en {elapsed:?}"
    );
    eprintln!(
        "rendimiento: 4000 sondas en {elapsed:?} ({:.0}/s)",
        4_000.0 / elapsed.as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn el_limite_de_velocidad_se_cumple() {
    // 300 sondas a 200/s: como mínimo 1,495 s (299 intervalos de 5 ms).
    let config = ScanConfig::new(512, 1_000, 200, 16).expect("config");
    let start = Instant::now();
    let outcome = scan_ports(
        &[Ipv4Addr::LOCALHOST],
        &ports(30_000..30_300),
        &config,
        &CancellationToken::new(),
        &Progress::new(),
    )
    .await;
    let elapsed = start.elapsed();
    assert_eq!(outcome.hosts[&Ipv4Addr::LOCALHOST].summary.scanned, 300);
    assert!(
        elapsed >= Duration::from_millis(1_490),
        "demasiado rápido: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "demasiado lento: {elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn la_cancelacion_es_inmediata() {
    let config = ScanConfig::new(64, 1_000, 100, 16).expect("config");
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        trigger.cancel();
    });
    let start = Instant::now();
    // Sin cancelar tardaría 50 s (5 000 sondas a 100/s).
    let outcome = scan_ports(
        &[Ipv4Addr::LOCALHOST],
        &ports(40_000..45_000),
        &config,
        &cancel,
        &Progress::new(),
    )
    .await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "cancelación lenta: {elapsed:?}"
    );
    let scanned = outcome
        .hosts
        .get(&Ipv4Addr::LOCALHOST)
        .map_or(0, |h| h.summary.scanned);
    assert!(scanned < 100, "siguió escaneando tras cancelar: {scanned}");
}

#[test]
fn planificar_un_16_es_rapido() {
    let engine = Engine::new(Scope::private_networks());
    let request = ScanRequest {
        command: "rendimiento".into(),
        targets: parse_targets(&["10.20.0.0/16"]).expect("objetivo"),
        excludes: parse_targets(&["10.20.5.0/24"]).expect("exclusión"),
        ports: Some(PortList::top(1_000).expect("puertos")),
        stages: vec![Stage::Discovery, Stage::PortScan],
        config: ScanConfig::new(200, 1_000, 1_000, 65_536).expect("config"),
    };
    let start = Instant::now();
    let plan = engine.plan(request).expect("plan");
    let elapsed = start.elapsed();
    assert_eq!(plan.hosts.len(), 65_534 - 256);
    assert_eq!(plan.estimated_connections, (65_534 - 256) * 1_000);
    assert!(
        elapsed < Duration::from_secs(2),
        "planificar un /16 tardó {elapsed:?}"
    );
}
