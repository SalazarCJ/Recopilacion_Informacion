# Instalación

## Requisitos

- Rust 1.85 o superior (edición 2024). Recomendado: `rustup` estable.
- Un compilador de C (gcc o clang): lo usan `ring` (criptografía de rustls) y SQLite, que se compila incluido.
  No hace falta CMake ni bibliotecas del sistema.
- Linux (plataforma principal). En otros sistemas compila, pero sin MAC, caché ARP ni gateway.
- No requiere privilegios de root.
- Opcional: base de datos OUI del sistema para identificar fabricantes (`hwdata` en Arch/Fedora, `ieee-data` en
  Debian/Ubuntu). Sin ella se usa una tabla mínima embebida.

## Compilar

```bash
cargo build --release
./target/release/nethunter --help
```

Instalar en `~/.cargo/bin`:

```bash
cargo install --path .
```

El binario es autocontenido (incluye SQLite y el catálogo CVE). El historial se crea al primer uso en
`~/.local/share/nethunter/nethunter.db` (o `$XDG_DATA_HOME/nethunter/`).

## Verificar

```bash
cargo fmt --check
cargo clippy --all-targets                  # sin avisos
cargo test                                  # unitarias + integración, solo tráfico a 127.0.0.1
cargo test --release --test performance -- --nocapture   # cifras de rendimiento
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --open
```

Las pruebas no usan red externa ni el historial del usuario (`NETHUNTER_DB` apunta a un archivo temporal).
