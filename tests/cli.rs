//! Pruebas de integración del binario `nethunter`: argumentos, validación, política de
//! alcance, salida JSON y códigos de salida. Ninguna prueba genera tráfico de red.

// En los ayudantes de prueba es aceptable abortar con un mensaje claro.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::{Command, Output};

fn nethunter(args: &[&str]) -> Output {
    nethunter_with_db(args, &temp_path("compartido.db"))
}

/// Ejecuta el binario con un historial propio: nunca toca el historial real del usuario.
fn nethunter_with_db(args: &[&str], db: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nethunter"))
        .args(args)
        .env("NETHUNTER_DB", db)
        .env_remove("NETHUNTER_SCOPE")
        .env_remove("NETHUNTER_OUI_DB")
        .env_remove("NETHUNTER_CVE_DB")
        .env_remove("RUST_LOG")
        .output()
        .expect("no se pudo ejecutar el binario")
}

fn temp_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Historial vacío exclusivo de una prueba.
fn fresh_db(name: &str) -> PathBuf {
    let path = temp_path(&format!("{name}.db"));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("el proceso terminó por una señal")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scope_file(name: &str, content: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, content).expect("no se pudo escribir el archivo de alcance");
    path
}

#[test]
fn ayuda_y_version() {
    let help = nethunter(&["--help"]);
    assert_eq!(code(&help), 0);
    for cmd in ["scan", "ports", "services", "audit", "report", "tui"] {
        assert!(stdout(&help).contains(cmd), "falta {cmd} en la ayuda");
    }
    assert!(stdout(&help).contains("Códigos de salida"));

    let version = nethunter(&["--version"]);
    assert_eq!(code(&version), 0);
    assert!(stdout(&version).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn dry_run_json_de_una_red_privada() {
    let out = nethunter(&["--json", "scan", "-t", "192.168.1.0/24", "--dry-run"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    assert_eq!(plan["hosts"].as_array().map(Vec::len), Some(254));
    assert_eq!(plan["stages"], serde_json::json!(["discovery"]));
    assert_eq!(plan["scope"]["kind"], "private_networks");
    assert!(plan["ports"].is_null());
}

#[test]
fn dry_run_texto_de_puertos() {
    let out = nethunter(&[
        "ports",
        "-t",
        "10.0.0.1-10",
        "--exclude",
        "10.0.0.5",
        "--top-ports",
        "50",
        "--dry-run",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("no se ha enviado tráfico"));
    assert!(text.contains("9 (10.0.0.1 … 10.0.0.10)"));
    assert!(text.contains("50 (top 50)"));
    assert!(text.contains("450 previstas"));
}

#[test]
fn audit_usa_todas_las_etapas() {
    let out = nethunter(&[
        "--json",
        "audit",
        "-t",
        "127.0.0.1",
        "-p",
        "22,80",
        "--dry-run",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    assert_eq!(plan["stages"].as_array().map(Vec::len), Some(5));
    assert_eq!(plan["ports"]["ports"], serde_json::json!([22, 80]));
}

#[test]
fn objetivo_publico_sin_alcance_se_rechaza() {
    let out = nethunter(&["scan", "-t", "8.8.8.8", "--dry-run"]);
    assert_eq!(code(&out), 4);
    assert!(stderr(&out).contains("--scope"));
}

#[test]
fn alcance_declarado_permite_objetivo_publico() {
    let path = scope_file("alcance-ok.txt", "# laboratorio\n203.0.113.0/24\n");
    let scope = path.to_string_lossy();
    let ok = nethunter(&[
        "scan",
        "-t",
        "203.0.113.10-20",
        "--scope",
        &scope,
        "--dry-run",
    ]);
    assert_eq!(code(&ok), 0, "{}", stderr(&ok));

    let fuera = nethunter(&["scan", "-t", "203.0.114.1", "--scope", &scope, "--dry-run"]);
    assert_eq!(code(&fuera), 4);
}

#[test]
fn redes_prohibidas_siempre_se_rechazan() {
    let path = scope_file("alcance-todo.txt", "0.0.0.0/0\n");
    let scope = path.to_string_lossy();
    let out = nethunter(&["scan", "-t", "224.0.0.1", "--scope", &scope, "--dry-run"]);
    assert_eq!(code(&out), 4);
    assert!(stderr(&out).contains("multidifusión"));
}

#[test]
fn archivo_de_alcance_inexistente() {
    let out = nethunter(&[
        "scan",
        "-t",
        "10.0.0.1",
        "--scope",
        "/no/existe.txt",
        "--dry-run",
    ]);
    assert_eq!(code(&out), 3);
}

#[test]
fn entradas_invalidas_devuelven_3() {
    for args in [
        &["scan", "-t", "10.0.0.300", "--dry-run"][..],
        &["ports", "-t", "10.0.0.1", "-p", "0", "--dry-run"],
        &["ports", "-t", "10.0.0.1", "--timeout-ms", "10", "--dry-run"],
        &["scan", "-t", "10.0.0.0/8", "--dry-run"],
        &[
            "scan",
            "-t",
            "10.0.0.1",
            "--exclude",
            "10.0.0.0/24",
            "--dry-run",
        ],
    ] {
        let out = nethunter(args);
        assert_eq!(code(&out), 3, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).starts_with("error:"));
    }
}

#[test]
fn uso_incorrecto_devuelve_2() {
    for args in [
        &["scan"][..],
        &["ports", "-t", "10.0.0.1", "-p", "22", "--top-ports", "5"],
        &["desconocido"],
        &["scan", "-t", "10.0.0.1", "-q", "-v"],
    ] {
        assert_eq!(code(&nethunter(args)), 2, "{args:?}");
    }
}

/// Abre un puerto local que acepta conexiones mientras dure la prueba.
fn local_listener() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local");
    let port = listener.local_addr().expect("dirección local").port();
    (listener, port)
}

#[test]
fn escaneo_de_puertos_en_loopback() {
    let (_listener, open) = local_listener();
    let closed = {
        let (listener, port) = local_listener();
        drop(listener);
        port
    };
    let ports = format!("{open},{closed}");
    let out = nethunter(&["--json", "ports", "-t", "127.0.0.1", "-p", &ports]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    let host = &report["hosts"][0];
    assert_eq!(host["ports"].as_array().map(Vec::len), Some(1));
    assert_eq!(host["ports"][0]["port"], open);
    assert_eq!(host["ports"][0]["state"], "open");
    assert_eq!(host["port_summary"]["closed"], 1);
    assert_eq!(report["ports_per_host"], 2);
}

#[test]
fn escaneo_de_puertos_en_texto() {
    let (_listener, open) = local_listener();
    let out = nethunter(&["ports", "-t", "127.0.0.1", "-p", &open.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("1 puertos abiertos"), "{text}");
    assert!(text.contains(&format!("{open}/tcp")), "{text}");
}

#[test]
fn host_sin_puertos_abiertos_no_se_lista_si_no_responde() {
    // 127.0.0.2 responde con RST: está activo aunque no tenga puertos abiertos.
    let out = nethunter(&["--json", "ports", "-t", "127.0.0.2", "-p", "1"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    assert_eq!(report["hosts"][0]["up_reason"]["kind"], "tcp_refused");
}

#[test]
fn descubrimiento_en_loopback() {
    let out = nethunter(&["--json", "scan", "-t", "127.0.0.1-4", "--rate", "500"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    assert_eq!(report["interrupted"], false);
    assert_eq!(report["hosts_probed"], 4);
    let hosts = report["hosts"].as_array().expect("lista de hosts");
    assert_eq!(hosts.len(), 4);
    assert_eq!(hosts[0]["ip"], "127.0.0.1");
    assert_eq!(hosts[0]["up_reason"]["kind"], "local_interface");
    for host in &hosts[1..] {
        assert_eq!(host["status"], "up");
        let kind = host["up_reason"]["kind"].as_str().unwrap_or_default();
        assert!(kind == "tcp_open" || kind == "tcp_refused", "{kind}");
    }
}

#[test]
fn descubrimiento_en_texto() {
    let out = nethunter(&["scan", "-t", "127.0.0.2"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("1 hosts activos de 1 sondeados"));
}

#[test]
fn interfaces_incluye_loopback() {
    let out = nethunter(&["--json", "interfaces"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let ctx: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON válido");
    let interfaces = ctx["interfaces"].as_array().expect("lista de interfaces");
    assert!(
        interfaces
            .iter()
            .any(|i| i["ip"] == "127.0.0.1" && i["network"] == "127.0.0.0/8")
    );
}

#[test]
fn base_oui_explicita_invalida_devuelve_3() {
    let out = nethunter(&["scan", "-t", "127.0.0.2", "--oui-db", "/no/existe/oui.txt"]);
    assert_eq!(code(&out), 3);
    assert!(stderr(&out).contains("OUI"));
}

#[test]
fn base_oui_explicita_valida() {
    let path = scope_file("oui-min.txt", "00-50-56   (hex)\t\tVMware, Inc.\n");
    let db = path.to_string_lossy();
    let out = nethunter(&["scan", "-t", "127.0.0.2", "--oui-db", &db]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
}

/// Servidor HTTP local mínimo que responde siempre lo mismo.
fn http_server(response: &'static str) -> u16 {
    use std::io::{Read, Write};
    let (listener, port) = local_listener();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
        }
    });
    port
}

#[test]
fn auditoria_historial_informe_y_comparacion() {
    let db = fresh_db("auditoria");
    let port = http_server(
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nX-Powered-By: PHP/7.4.3\r\n\r\n<title>x</title>",
    );
    let ports = port.to_string();

    let audit = nethunter_with_db(&["--json", "audit", "-t", "127.0.0.1", "-p", &ports], &db);
    assert_eq!(code(&audit), 0, "{}", stderr(&audit));
    let report: serde_json::Value = serde_json::from_str(&stdout(&audit)).expect("JSON válido");
    let service = &report["hosts"][0]["ports"][0]["service"];
    assert_eq!(service["product"], "Apache httpd");
    assert_eq!(service["version"], "2.4.49");
    let ids: Vec<&str> = report["findings"]
        .as_array()
        .expect("hallazgos")
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    for expected in [
        "NH-CVE-2021-42013",
        "NH-CVE-2021-41773",
        "NH-EOL-PHP",
        "NH-HTTP-005",
    ] {
        assert!(ids.contains(&expected), "falta {expected}: {ids:?}");
    }
    let cve = report["findings"]
        .as_array()
        .and_then(|f| f.iter().find(|f| f["id"] == "NH-CVE-2021-42013"))
        .expect("CVE");
    assert_eq!(
        cve["status"], "potential",
        "nunca confirmado solo por versión"
    );
    assert!(stderr(&audit).contains("Guardado en el historial como #1"));

    // Segunda auditoría, sin el servidor HTTP: el puerto ya no está abierto.
    let closed = {
        let (listener, port) = local_listener();
        drop(listener);
        port.to_string()
    };
    let second = nethunter_with_db(&["--json", "audit", "-t", "127.0.0.1", "-p", &closed], &db);
    assert_eq!(code(&second), 0, "{}", stderr(&second));

    let history = nethunter_with_db(&["--json", "history"], &db);
    let list: serde_json::Value = serde_json::from_str(&stdout(&history)).expect("JSON válido");
    assert_eq!(list.as_array().map(Vec::len), Some(2));
    assert_eq!(list[0]["id"], 2, "el más reciente primero");

    let html_path = temp_path("informe.html");
    let html = nethunter_with_db(
        &[
            "report",
            "--audit",
            "1",
            "--format",
            "html",
            "--out",
            &html_path.to_string_lossy(),
        ],
        &db,
    );
    assert_eq!(code(&html), 0, "{}", stderr(&html));
    let content = std::fs::read_to_string(&html_path).expect("informe HTML");
    assert!(content.contains("Resumen ejecutivo") && content.contains("CVE-2021-42013"));

    let json = nethunter_with_db(&["report", "--format", "json"], &db);
    let latest: serde_json::Value = serde_json::from_str(&stdout(&json)).expect("JSON válido");
    assert_eq!(latest["findings"].as_array().map(Vec::len), Some(0));

    let diff = nethunter_with_db(&["diff", "1", "2"], &db);
    assert_eq!(code(&diff), 0, "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(
        text.contains(&format!("- puerto 127.0.0.1:{port}")),
        "{text}"
    );
    assert!(text.contains("resuelto"), "{text}");

    let missing = nethunter_with_db(&["report", "--audit", "99"], &db);
    assert_eq!(code(&missing), 3);

    let ops = nethunter_with_db(&["history", "--operations"], &db);
    assert!(stdout(&ops).contains("completado"), "{}", stdout(&ops));
}

#[test]
fn registro_de_rechazos_y_no_save() {
    let db = fresh_db("rechazos");
    assert_eq!(code(&nethunter_with_db(&["scan", "-t", "8.8.8.8"], &db)), 4);
    let ok = nethunter_with_db(&["scan", "-t", "127.0.0.2", "--no-save"], &db);
    assert_eq!(code(&ok), 0, "{}", stderr(&ok));
    let ops = stdout(&nethunter_with_db(&["history", "--operations"], &db));
    assert!(
        ops.contains("rechazado: objetivo no autorizado 8.8.8.8"),
        "{ops}"
    );
    let audits = stdout(&nethunter_with_db(&["history"], &db));
    assert!(
        audits.contains("vacío"),
        "--no-save no debe guardar: {audits}"
    );
}
