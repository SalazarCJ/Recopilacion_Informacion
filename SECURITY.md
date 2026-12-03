# Seguridad y uso responsable

NetHunter es exclusivamente una herramienta de **auditoría defensiva**. Escanear sistemas sin autorización puede ser
ilegal. Usted es responsable de contar con permiso expreso, preferiblemente por escrito y con el alcance delimitado.

## Política de alcance

1. **Redes que nunca se escanean**, aunque se declaren: `0.0.0.0/8`, `224.0.0.0/4` (multidifusión) y `240.0.0.0/4`
   (reservada, incluye `255.255.255.255`). Un rango que las toque se rechaza entero.
2. **Sin `--scope`** solo se permiten `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8` y `169.254.0.0/16`.
   `100.64.0.0/10` (CGNAT) no está incluida: no suele ser una red propia.
3. **Con `--scope <ARCHIVO>`** (o `NETHUNTER_SCOPE`) solo se permite lo declarado (una entrada por línea, `#` para
   comentarios). Las redes privadas también deben declararse.
4. Cada objetivo debe estar **completamente** contenido en el alcance; si no, la operación entera se rechaza (código 4)
   antes de enviar tráfico. La TUI aplica exactamente la misma comprobación.

```text
# alcance.txt: auditoría autorizada por ACME, ticket SEC-123, vigente hasta 2026-12-31
192.168.10.0/24
203.0.113.0/28
```

## Límites

| Límite | Defecto | Máximo |
|--------|---------|--------|
| Hosts por operación (`--max-hosts`) | 4096 | 65536 |
| Conexiones simultáneas (`--concurrency`) | 200 | 2048 |
| Nuevas conexiones por segundo (`--rate`) | 1000 | 20000 |
| Timeout por sonda (`--timeout-ms`) | 1500 | 60000 (mín. 50) |

El número de hosts se comprueba antes de expandir los objetivos. La velocidad se reparte de forma uniforme (sin
ráfagas) y se aplica a **todas** las etapas. No existe un modo «sin límite».

## Tráfico que genera cada etapa

| Etapa | Por host o servicio |
|-------|---------------------|
| Descubrimiento | Hasta 8 conexiones TCP por host (se detiene en la primera respuesta). La caché ARP y la tabla de rutas solo se **leen** |
| Puertos | 1 conexión TCP por puerto, cerrada de inmediato con FIN y sin datos |
| Servicios | Banner pasivo + como mucho una sonda mínima y una comprobación TLS por puerto. Nada a impresoras, protocolos industriales ni protocolos binarios |
| Protocolos | HTTP: 1 `GET /`. TLS: 4 handshakes (1.0, 1.1, 1.2 sin completar; 1.3 completo). DNS: 2 consultas (`version.bind` y `example.com`) |
| Evaluación | Ninguno: trabaja sobre lo ya observado |

Sin paquetes crudos, ICMP, ARP activo, fragmentación ni privilegios de root. Las direcciones de las interfaces propias
no se sondean.

## Lo que NetHunter no hace (ni se aceptará)

Explotación automática, autenticación con credenciales (ni por defecto ni por fuerza bruta), persistencia, ejecución
remota de comandos, evasión de IDS/cortafuegos, paquetes malformados y cualquier forma de denegación de servicio.
Las comprobaciones «sin autenticación» (Redis, Elasticsearch, Docker) solo leen la respuesta a una petición de
información (`PING`, `GET /`, `GET /version`).

## Datos de red no confiables

Todo lo que llega de la red se trata como hostil:

- Lecturas limitadas en bytes (8–32 KiB) y en tiempo; un servidor que inunda o calla no bloquea la herramienta.
- Banners y cabeceras saneados (sin caracteres de control ni secuencias de escape de terminal) y truncados.
- El HTML escapa todo el contenido y no carga recursos externos ni JavaScript.
- Los parsers de HTTP, TLS, DNS, X.509, MAC, OUI, rutas y ARP se prueban con miles de entradas aleatorias y mutadas.
- El cliente TLS **no valida** la cadena de certificados (hay que poder inspeccionar certificados inválidos), pero sí
  las firmas del handshake; solo se usa para peticiones de inspección.

## Trazabilidad

Cada operación (incluidas simulaciones, rechazos por alcance y errores) se registra en el historial
(`nethunter history --operations`) con fecha, objetivos, alcance y resultado. Con `-v` también se registra en stderr.

## Hallazgos

Los hallazgos **potenciales** (p. ej. una versión dentro del rango de un CVE) no son vulnerabilidades confirmadas:
las distribuciones aplican parches sin cambiar la versión anunciada. Verifíquelos antes de actuar o informar.

## Garantías del código

`unsafe` prohibido en todo el crate; `unwrap`, `expect` y `panic!` vetados fuera de los tests (clippy).

## Notificar vulnerabilidades

Notifique los fallos de NetHunter de forma privada a quien mantenga el proyecto, no en issues públicos.
