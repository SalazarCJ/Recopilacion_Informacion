# Arquitectura de NetHunter

## 1. Principios

- **Un solo motor.** La CLI y la TUI solo construyen un `ScanRequest` y presentan resultados; la validación y la
  orquestación viven en `core::Engine`.
- **Planificar antes de ejecutar.** `Engine::plan` autoriza, expande y acota la operación sin enviar tráfico.
  `Engine::execute` solo acepta un `ScanPlan` ya validado: es imposible escanear algo que no haya pasado por la
  política de alcance.
- **Núcleo sin dependencias internas.** `core` no importa ningún otro módulo, salvo `core::engine`, raíz de composición
  que encadena las etapas. Los módulos de etapa dependen de `core`, nunca de las interfaces.
- **Sin `unsafe`, sin privilegios.** TCP connect, sin paquetes crudos: funciona sin root y no puede emitir paquetes
  malformados.
- **Errores tipados.** La biblioteca devuelve `NetHunterError` (`thiserror`); solo la CLI usa `anyhow` y traduce a
  código de salida.
- **Red = datos hostiles.** Toda lectura está acotada en bytes y tiempo, y todo texto se sanea antes de mostrarse.

## 2. Diagrama de componentes

```
                ┌──────────────┐               ┌──────────────┐
  usuario ────► │     cli      │               │     tui      │  Ratatui + crossterm
                └──────┬───────┘               └──────┬───────┘
                       │ ScanRequest                   │ ScanRequest
                       ▼                               ▼
   ┌───────────────────────────────────────────────────────────────────────────┐
   │ core: target · ports · scope · config · model · error · progress · throttle│
   │                                                                           │
   │   Engine::plan ──► ScanPlan ──► Engine::execute(plan, cancel, progress)   │
   └──────┬──────────────┬──────────────┬───────────────┬─────────────┬────────┘
          ▼              ▼              ▼               ▼             ▼
      discovery  ──►  scanner   ──►  fingerprint ──►  protocols ──►  security
      hosts, ARP,     TCP connect    banners y        HTTP, TLS,     reglas, CVE/EOL,
      OUI, gateway    (probe)        sondas mínimas   DNS, X.509     riesgo
                                                                       │
                                        ScanReport ◄───────────────────┘
                                            │
                          ┌─────────────────┴────────────────┐
                          ▼                                  ▼
                      reporting                           storage
                      JSON · HTML · resumen · diff        SQLite: audits + operations
```

## 3. Estructura de directorios

```
Cargo.toml / clippy.toml     dependencias y lints (unsafe prohibido; unwrap/expect/panic vetados fuera de tests)
data/cve_catalog.json        catálogo CVE/EOL embebido (include_str!)
src/
  main.rs                    parseo, logging, ejecución y código de salida
  lib.rs                     módulos y mapa de responsabilidades
  core/
    error.rs                 NetHunterError, ExitStatus
    target.rs                TargetSpec, Ipv4Interval, expansión
    ports.rs                 PortList, PRIORITY_PORTS, DEFAULT_TOP_PORTS
    scope.rs                 Scope: permitidas y prohibidas
    config.rs                ScanConfig y límites
    model.rs                 Host, PortResult, Service, HttpInfo, TlsInfo, DnsInfo, Finding, ScanReport…
    progress.rs              Progress (contadores atómicos para CLI/TUI)
    throttle.rs              RateLimiter (espaciado uniforme, sin ráfagas)
    engine.rs                Stage, stages_for, ScanRequest, ScanPlan, Engine
  discovery/                 interfaces.rs, hosts.rs, arp.rs, oui.rs
  scanner/                   probe.rs (tcp_probe), mod.rs (scan_ports por puerto)
  fingerprint/               ports.rs (servicio/TLS/sonda por puerto), signatures.rs (puras), mod.rs
  protocols/                 io.rs (E/S acotada, sanitize), http.rs, tls_client.rs (rustls de inspección),
                             tls.rs (ClientHello manual, X.509), dns.rs, mod.rs (orquestación)
  security/                  rules.rs, catalog.rs, version.rs, risk.rs, mod.rs (assess)
  reporting/                 summary.rs, html.rs, diff.rs, mod.rs (json, render)
  storage/mod.rs             Store (SQLite vía sqlx)
  tui/                       app.rs (estado y teclas), ui.rs (dibujo), mod.rs (bucle de eventos)
  cli/                       args.rs, mod.rs, scan.rs, history.rs, output.rs, progress_line.rs
tests/
  cli.rs                     binario real: códigos de salida, alcance, JSON, historial, informes, diff
  robustness.rs              fuzzing determinista de parsers, servidores hostiles, alcance
  performance.rs             rendimiento, límite de velocidad, cancelación, planificación de un /16
  data/                      certificado y clave autofirmados SOLO para pruebas
```

## 4. Tipos principales

| Tipo | Módulo | Descripción |
|------|--------|-------------|
| `TargetSpec`, `Ipv4Interval` | `core::target` | Objetivo validado (dirección, CIDR normalizado, rango) e intervalos |
| `PortList` | `core::ports` | Lista no vacía, sin duplicados, con su origen (`Explicit` / `Top(n)`) |
| `Scope` | `core::scope` | Redes autorizadas; `authorize(&TargetSpec)` |
| `ScanConfig` | `core::config` | Concurrencia, timeout, velocidad, máx. hosts; solo construible validado |
| `Stage`, `ScanRequest`, `ScanPlan` | `core::engine` | Etapas, petición y plan autorizado con estimaciones |
| `Progress` / `ProgressSnapshot` | `core::progress` | Progreso observable sin bloquear |
| `Host`, `PortResult`, `PortSummary`, `Service`, `Confidence` | `core::model` | Inventario; solo se guardan los puertos abiertos |
| `HttpInfo`, `TlsInfo`, `CertificateInfo`, `DnsInfo` | `core::model` | Resultados del análisis de protocolos |
| `Finding`, `Severity`, `FindingStatus`, `Evidence` | `core::model` | Hallazgos; versión → como mucho `Potential` |
| `ScanReport` | `core::model` | Resultado completo, (de)serializable, `schema_version` |
| `ProbeOutcome` | `scanner::probe` | `Open`, `Refused`, `Timeout`, `Unreachable`, `Error` |
| `OuiDb`, `Catalog`, `Risk` | `discovery::oui`, `security` | Fabricantes, CVE/EOL, puntuación |
| `Store`, `AuditSummary`, `Operation` | `storage` | Historial y registro de operaciones |
| `App`, `Action`, `View` | `tui::app` | Estado de la TUI sin E/S |

## 5. Flujo de ejecución

```
main → Cli::parse (uso incorrecto → 2) → init_logging → cli::run
  scan/ports/services/audit (cli::scan):
    open_store (opcional: si falla, se avisa y se continúa sin guardar)
    Scope::from_file | private_networks ; parse_targets, PortList, ScanConfig::new      → 3 si inválido
    Engine::plan: etapas, Scope::authorize por objetivo (→ 4), expand_targets (→ 3)
    --dry-run → print_plan
    Engine::load_resources(--oui-db, --cve-db)  (lectura en spawn_blocking)
    Ctrl+C → CancellationToken ; línea de progreso ← Progress
    Engine::execute:
       network_context
       Discovery?        discovery::discover (sondeo + ARP + enrich)
       PortScan?         scanner::scan_ports (solo hosts no descartados) + enrich si no hubo descubrimiento
       ServiceDetection? fingerprint::identify_services
       ProtocolAnalysis? protocols::analyze
       SecurityAssessment? security::assess (sin tráfico)
       → ScanReport (+ avisos, interrupted)
    Store::save → print_report ; Store::log_operation (también en rechazos y errores)      → 0, o 130
  report/history/diff (cli::history): Store → reporting → stdout/archivo
  tui: bucle de eventos en block_in_place; operaciones en tareas Tokio con el mismo Engine
```

Concurrencia: cada etapa usa un semáforo (como mucho `--concurrency` conexiones o tareas vivas) y un `RateLimiter`
compartido; los permisos se obtienen **antes** de crear cada tarea, así que la memoria no crece con el objetivo. La
cancelación es cooperativa (`tokio::select!` con `biased` hacia la cancelación) y conserva los resultados parciales.

## 6. Dependencias

| Crate | Uso | Por qué |
|-------|-----|---------|
| `tokio`, `tokio-util` | Runtime, sockets, timers, señales, `CancellationToken` | Concurrencia asíncrona estándar |
| `clap` | CLI | Validación, ayuda y variables de entorno declarativas |
| `serde`, `serde_json` | Modelo, informes, catálogo | |
| `thiserror`, `anyhow` | Errores tipados / contexto en la CLI | |
| `tracing`, `tracing-subscriber` | Registro con niveles y `RUST_LOG` | |
| `ipnet` (serde) | Parseo y normalización CIDR | |
| `chrono` (sin features por defecto) | Fechas de informes y certificados | |
| `if-addrs` | Interfaces de red | Portable y sin `unsafe` propio |
| `rustls`, `tokio-rustls` (backend `ring`) | TLS de inspección | Sin OpenSSL ni CMake; `ring` evita el build de `aws-lc-rs` |
| `x509-parser` | Certificados | Mantenido (rusticata) |
| `sqlx` (sqlite, sin macros) | Historial | SQLite incluido; sin macros para no necesitar BD al compilar |
| `ratatui` (crossterm reexportado) | TUI | Se usa `ratatui::crossterm` para garantizar versiones compatibles |

**No se usa `reqwest`.** NetHunter necesita controlar exactamente qué envía (una sola petición, sin redirecciones ni
reintentos), aplicar los mismos límites de tiempo, tamaño y velocidad que al resto de sondas y trabajar sobre el flujo
TLS de inspección. Un cliente HTTP/1.1 mínimo (`protocols::http`, ~100 líneas) cumple esos requisitos con menos
superficie.

**TLS heredado.** rustls solo implementa TLS 1.2 y 1.3. Para detectar TLS 1.0/1.1 (hallazgo frecuente) se envía un
*ClientHello* construido a mano y se parsea el *ServerHello* (y el certificado, que en ≤1.2 viaja en claro) sin
completar el handshake.

## 7. Plan de pruebas (implementado)

| Nivel | Qué cubre | Dónde |
|-------|-----------|-------|
| Unitarias (160) | Parsers, expansión, alcance, límites, sondas en loopback, firmas, TLS contra un servidor rustls en el propio proceso, DNS, reglas, catálogo, riesgo, HTML (incluida inyección), historial, estado y dibujo de la TUI | `#[cfg(test)]` en cada módulo |
| Integración CLI (20) | Binario real: ayuda, códigos 0/2/3/4, dry-run, descubrimiento, puertos, auditoría con CVE potenciales, historial, informes, diff, registro de rechazos | `tests/cli.rs` |
| Robustez y seguridad (7) | 5 000 entradas aleatorias o mutadas por parser sin pánicos; servidores que inundan, callan o envían secuencias de escape; intentos de eludir el alcance | `tests/robustness.rs` |
| Rendimiento (4) | ~20 000 sondas/s en loopback (el límite de `--rate`), cumplimiento de `--rate 200`, cancelación en < 2 s, planificación de un /16 | `tests/performance.rs` |
| Manuales (no automatizadas) | TUI en un pty real; TLS 1.0 contra `openssl s_server`; auditoría de la red local propia | — |

Todas las pruebas usan solo 127.0.0.1 y un historial temporal. Comprobaciones: `cargo fmt --check`,
`cargo clippy --all-targets`, `cargo test`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
