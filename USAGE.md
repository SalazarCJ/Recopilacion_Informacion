# Uso

```
nethunter [OPCIONES GLOBALES] <COMANDO> [OPCIONES]
```

## Comandos

| Comando | Qué hace | Tráfico |
|---------|----------|---------|
| `interfaces` | Interfaces IPv4, MAC y gateway por defecto | No |
| `scan` | Descubrimiento de hosts (+ puertos si se indica `-p`/`--top-ports`) | Sí |
| `ports` | Escaneo de puertos TCP (top 100 por defecto) de todos los objetivos | Sí |
| `services` | Puertos + identificación de servicios | Sí |
| `audit` | Descubrimiento, puertos, servicios, protocolos y evaluación de seguridad | Sí |
| `report` | Informe HTML o JSON de una auditoría del historial | No |
| `history` | Historial de auditorías o registro de operaciones | No |
| `diff A B` | Cambios entre dos auditorías | No |
| `tui` | Panel interactivo | Sí (al iniciar operaciones) |

## Opciones globales

| Opción | Efecto |
|--------|--------|
| `--json` | Salida JSON en stdout (plan, resultados, historial, comparación) |
| `--db ARCHIVO` | Historial SQLite (también `NETHUNTER_DB`; por defecto `~/.local/share/nethunter/nethunter.db`) |
| `-v`, `-vv`, `-vvv` | Registro info / debug / trace en stderr (`RUST_LOG` tiene prioridad) |
| `-q` | Solo errores en stderr (y sin línea de progreso) |

## Opciones de `scan`, `ports`, `services`, `audit`

| Opción | Descripción |
|--------|-------------|
| `-t, --target` | `192.168.1.10`, `192.168.1.0/24`, `192.168.1.10-20`, `10.0.0.250-10.0.1.5`. Repetible o separado por comas. **Obligatorio** |
| `--exclude` | Objetivos a excluir (mismos formatos) |
| `--scope ARCHIVO` | Alcance autorizado (también `NETHUNTER_SCOPE`). Ver SECURITY.md |
| `-p, --ports` | `22,80,443,8000-8100` |
| `--top-ports N` | Los N puertos más relevantes (excluyente con `-p`) |
| `--concurrency N` | Conexiones simultáneas (1–2048, defecto 200) |
| `--timeout-ms MS` | Timeout por sonda (50–60000, defecto 1500) |
| `--rate N` | Nuevas conexiones por segundo (1–20000, defecto 1000) |
| `--max-hosts N` | Hosts por operación (1–65536, defecto 4096) |
| `--oui-db ARCHIVO` | Base OUI (IEEE `oui.txt`, Wireshark `manuf`, `nmap-mac-prefixes`; también `NETHUNTER_OUI_DB`) |
| `--cve-db ARCHIVO` | Catálogo CVE/EOL adicional en JSON (también `NETHUNTER_CVE_DB`) |
| `--dry-run` | Valida y muestra el plan sin enviar tráfico |
| `--no-save` | No guarda el resultado en el historial |

Las redes CIDR excluyen la dirección de red y la de difusión (salvo `/31` y `/32`); `192.168.1.77/24` se normaliza a
`192.168.1.0/24`. `ports`, `services` y `audit` sin `-p` usan el top 100.

En una terminal se muestra una línea de progreso en stderr. Ctrl+C detiene la operación, muestra y guarda los
resultados parciales (marcados como interrumpidos) y termina con el código 130.

## Etapas

### Descubrimiento (`scan`, `audit`)

Para cada host, conexión TCP en paralelo a 80, 443, 22, 445, 3389, 8080, 53 y 139; la primera respuesta concluyente
termina el sondeo. Después se lee la caché ARP para obtener MAC y fabricante.

| Evidencia | Significado |
|-----------|-------------|
| `tcp/N abierto` | El puerto aceptó la conexión |
| `tcp/N rechazado (RST)` | El host existe aunque el puerto esté cerrado |
| `caché ARP` | Filtra TCP, pero el kernel resolvió su MAC: está en la red local |
| `este equipo` | Dirección de una interfaz local (no se sondea) |

### Puertos

TCP connect recorriendo **un puerto en todos los hosts y luego el siguiente**, para repartir la carga. Estados:
abierto, cerrado (RST) o filtrado (sin respuesta). Solo se listan los abiertos; el resto se resume por host.
`ports` y `services` escanean todos los objetivos sin descubrimiento previo; `audit` solo los hosts activos.

### Servicios

Como mucho dos o tres conexiones por puerto: lectura pasiva del banner y, si el servidor no habla primero, **una**
sonda mínima (HTTP `GET /`, Redis `PING`, PostgreSQL `SSLRequest`, Memcached `version`, Docker `GET /version`). En
puertos TLS se negocia TLS antes. No se envía nada a impresoras (9100, 515), protocolos industriales ni protocolos
binarios (SMB, RDP, MS-SQL…): se identifican por banner o por puerto con confianza baja (30 %).

### Protocolos (`audit`)

| Análisis | Datos |
|----------|-------|
| HTTP(S) | Estado, cabeceras (como mucho 64), título |
| TLS | Soporte de TLS 1.0, 1.1, 1.2 y 1.3; suite elegida por versión; certificado (sujeto, emisor, SAN, validez, firma, clave) |
| DNS | `version.bind` y si resuelve recursivamente `example.com` |

### Evaluación (`audit`)

Cada hallazgo tiene identificador estable (`NH-SVC-*`, `NH-TLS-*`, `NH-HTTP-*`, `NH-DNS-*`, `NH-CVE-*`, `NH-EOL-*`),
severidad (crítico, alto, medio, bajo, informativo), **estado** y evidencias:

- **confirmado**: evidencia directa no intrusiva (Redis respondió `+PONG` sin autenticación, TLS 1.0 negociado…);
- **potencial**: indicio que hay que verificar (versión dentro del rango de un CVE, servicio identificado solo por puerto);
- **informativo**: contexto sin riesgo.

Riesgo: crítico 40, alto 20, medio 8, bajo 2 puntos (los potenciales la mitad), con un máximo de 100.

## Historial e informes

```bash
nethunter history                            # auditorías guardadas
nethunter history --operations               # registro de operaciones (incluye simulaciones, rechazos y errores)
nethunter report --out informe.html          # HTML de la última auditoría
nethunter report --audit 3 --format json     # JSON de la auditoría #3
nethunter diff 3 5                           # hosts, puertos, servicios y hallazgos nuevos o resueltos
```

El HTML es un único archivo sin JavaScript ni recursos externos, con tema claro/oscuro y versión imprimible: resumen
ejecutivo, dispositivos, hallazgos técnicos con evidencias y recomendaciones, servicios y limitaciones de la ejecución.
El JSON es el `ScanReport` completo (`schema_version` 1).

### Catálogo CVE/EOL propio (`--cve-db`)

```json
{ "entries": [ {
    "id": "CVE-2099-0001", "kind": "cve", "product": "nginx", "severity": "high",
    "title": "…", "description": "…", "recommendation": "…",
    "affected": [ { "from": "1.20.0", "to_excluding": "1.24.0" }, { "exact": "1.25.1" } ],
    "references": ["https://…"] } ] }
```

`product` debe coincidir (sin distinguir mayúsculas) con el producto detectado: `OpenSSH`, `Dropbear`, `vsftpd`,
`ProFTPD`, `Apache httpd`, `nginx`, `Microsoft IIS`, `Exim`, `OpenSSL`, `PHP`… (los de cabeceras `Server` y
`X-Powered-By` también se evalúan).

## TUI

`nethunter tui` (usa el mismo historial que la CLI; `--db` también aplica).

| Tecla | Acción |
|-------|--------|
| `Tab` / `Shift+Tab` / `1`–`7` | Cambiar de vista: Panel, Dispositivos, Puertos, Servicios, Riesgos, Historial, Configuración |
| `↑` `↓` (`k` `j`) | Seleccionar fila |
| `e` o `/` | Editar objetivos (como `--target`, separados por comas) |
| `p` | Cambiar perfil: scan → ports → services → audit |
| `s` (o `Enter` en el panel) | Iniciar la operación |
| `c` | Cancelar (se guardan los resultados parciales) |
| `Enter` | Historial: cargar auditoría · Configuración: editar valor |
| `r` | Recargar historial |
| `q`, `Ctrl+C` | Salir |

Las operaciones de la TUI aplican la misma política de alcance y los mismos límites que la CLI.

## Ejemplos

```bash
nethunter interfaces
nethunter scan --target 192.168.1.0/24
nethunter ports --target 192.168.1.10 --top-ports 1000
nethunter services -t 192.168.1.10 -p 21,22,25,80,443,3306,6379
nethunter audit -t 192.168.1.0/28 --exclude 192.168.1.1 --rate 200
nethunter --json audit -t 10.0.0.5 > auditoria.json
nethunter scan -t 203.0.113.0/28 --scope alcance.txt --dry-run
```

## Códigos de salida

| Código | Significado |
|--------|-------------|
| 0 | Correcto |
| 1 | Error inesperado (E/S, historial) |
| 2 | Uso incorrecto de la CLI |
| 3 | Entrada inválida (objetivo, puertos, alcance, configuración, OUI, catálogo, demasiados hosts, auditoría inexistente) |
| 4 | Objetivo fuera del alcance autorizado |
| 130 | Cancelado por el usuario con Ctrl+C (resultados parciales mostrados y guardados) |
