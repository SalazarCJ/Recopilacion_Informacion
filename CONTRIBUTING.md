# Contribuir

## Convenciones

- **Idioma:** identificadores en inglés (convención del ecosistema Rust); documentación, mensajes al usuario, comentarios y
  nombres de tests en español.
- **Capas:** `core` (salvo `core::engine`, la raíz de composición) no depende de ningún otro módulo. La CLI y la TUI no
  contienen reglas de negocio: construyen un `ScanRequest` y llaman al `Engine`.
- **Errores:** la biblioteca devuelve `core::Result<T>` con `NetHunterError`; cada variante se mapea a un `ExitStatus`.
  `anyhow` solo en `cli` y `main`.
- **Sin `unwrap`/`expect`/`panic!`** fuera de los tests (clippy lo avisa). `unsafe` está prohibido.
- **Documentación:** todo elemento público lleva rustdoc (`missing_docs` está activo), incluida la sección `# Errors`.
- **Dependencias:** solo si son necesarias, justificadas en ARCHITECTURE.md.
- **Pruebas de red:** solo contra servidores levantados por la propia prueba en `127.0.0.1`; nunca hosts externos.
- **Datos de red:** toda lectura con límite de bytes y tiempo; todo texto recibido pasa por `protocols::io::sanitize`.

## Añadir una regla de seguridad

1. Implementarla en `security/rules.rs` con un identificador nuevo y estable (`NH-<ÁREA>-NNN`).
2. Estado `Confirmed` solo con evidencia directa no intrusiva; si depende de la versión o del puerto, `Potential`.
3. Incluir evidencia observable y una recomendación accionable.
4. Añadir una prueba en `security/mod.rs`.

## Añadir una entrada CVE/EOL

Editar `data/cve_catalog.json` con rangos verificados contra la fuente oficial (NVD o el aviso del fabricante) e incluir
la referencia. El test `security::catalog` valida el archivo.

## Añadir una firma de servicio

`fingerprint/signatures.rs` (funciones puras) con pruebas a partir de banners reales. Si requiere enviar una sonda,
añadirla en `fingerprint/ports.rs::probe_for` y comprobar que no tiene efectos en el servidor.

## Antes de enviar cambios

```bash
cargo fmt
cargo clippy --all-targets      # sin avisos
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Las funcionalidades que contradigan [SECURITY.md](SECURITY.md) (explotación, credenciales, evasión, DoS) no se aceptan.
