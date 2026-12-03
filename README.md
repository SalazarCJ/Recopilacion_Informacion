# NetHunter — Network Intelligence Scanner

Herramienta en Rust de reconocimiento e inteligencia de redes para **auditorías defensivas y autorizadas**:
descubrimiento de hosts, escaneo de puertos TCP, identificación de servicios, análisis de protocolos (HTTP, TLS, DNS),
evaluación de seguridad con correlación CVE informativa, historial con comparación de auditorías, informes HTML/JSON y
un panel interactivo en terminal.

> ⚠️ Úsela solo sobre redes propias o con autorización expresa por escrito. Lea [SECURITY.md](SECURITY.md).

## Características

| Área | Qué hace |
|------|----------|
| Alcance | Solo redes privadas por defecto; `--scope` para objetivos autorizados; redes prohibidas siempre bloqueadas |
| Descubrimiento | TCP connect sin root, caché ARP (MAC), fabricante por OUI (base IEEE del sistema), interfaces y gateway |
| Puertos | TCP connect con concurrencia, velocidad sin ráfagas, timeouts y cancelación con Ctrl+C |
| Servicios | Banners y una sonda mínima por puerto: SSH, FTP, SMTP, POP3/IMAP, HTTP(S), MySQL/MariaDB, PostgreSQL, Redis, Memcached, Elasticsearch, Docker, VNC, Telnet… con nivel de confianza |
| Protocolos | Cabeceras HTTP, versiones TLS 1.0–1.3 (incluidas las obsoletas), suite, certificado X.509, `version.bind` y recursión DNS |
| Seguridad | ~40 reglas (servicios inseguros, TLS, HTTP, DNS), catálogo CVE/EOL ampliable, riesgo 0–100; las coincidencias por versión son siempre *potenciales* |
| Informes | HTML autocontenido (resumen ejecutivo, hallazgos, recomendaciones), JSON, historial SQLite, comparación entre auditorías, registro de operaciones |
| TUI | Panel, dispositivos, puertos, servicios, riesgos, historial y configuración, con progreso en vivo |

## Inicio rápido

```bash
cargo build --release
./target/release/nethunter interfaces                        # interfaces y gateway (sin tráfico)
./target/release/nethunter scan  -t 192.168.1.0/24           # hosts activos
./target/release/nethunter audit -t 192.168.1.1              # auditoría completa (se guarda en el historial)
./target/release/nethunter report --out informe.html         # informe de la última auditoría
./target/release/nethunter tui                               # panel interactivo
```

## Documentación

- [INSTALLATION.md](INSTALLATION.md): requisitos y compilación.
- [USAGE.md](USAGE.md): comandos, opciones, TUI, formatos y códigos de salida.
- [ARCHITECTURE.md](ARCHITECTURE.md): módulos, tipos, flujo, dependencias y pruebas.
- [SECURITY.md](SECURITY.md): uso autorizado, alcance, límites y tráfico generado.
- [CONTRIBUTING.md](CONTRIBUTING.md): convenciones y comprobaciones.

## Limitaciones conocidas

- Solo IPv4 y TCP (sin UDP: SNMP, DNS por UDP, etc.). Sin resolución de nombres de host.
- Sin ICMP ni paquetes crudos (por diseño: no requiere root). Un host remoto que filtre los puertos de descubrimiento no se detecta.
- MAC, gateway y caché ARP solo en Linux y en redes conectadas directamente.
- La identificación de servicios es deliberadamente poco intrusiva: algunos servicios quedan con confianza baja.
- El catálogo CVE es corto y conservador; amplíelo con `--cve-db`. Las versiones parcheadas por las distribuciones
  (*backports*) producen falsos positivos: por eso esos hallazgos son siempre *potenciales*.
