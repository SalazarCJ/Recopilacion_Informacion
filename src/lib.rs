//! # NetHunter — Network Intelligence Scanner
//!
//! Biblioteca de reconocimiento de redes para **auditorías defensivas autorizadas**.
//!
//! El binario `nethunter` es una capa fina sobre esta biblioteca: toda la lógica vive en
//! los módulos siguientes, y tanto la CLI como la TUI usan el mismo [`core::Engine`].
//!
//! | Módulo          | Responsabilidad                                   | Fase |
//! |-----------------|---------------------------------------------------|------|
//! | [`core`]        | Tipos, validación, alcance, configuración, motor  | 1    |
//! | [`cli`]         | Argumentos, despacho y presentación               | 1    |
//! | [`discovery`]   | Hosts activos, interfaces, gateway, MAC/OUI       | 2    |
//! | [`scanner`]     | Escaneo TCP connect con concurrencia y velocidad  | 3    |
//! | [`fingerprint`] | Identificación de servicios y versiones           | 4    |
//! | [`protocols`]   | Análisis HTTP, TLS y DNS                          | 5    |
//! | [`security`]    | Reglas de riesgo y correlación CVE                | 6    |
//! | [`reporting`]   | JSON, HTML, comparación de auditorías             | 7    |
//! | [`storage`]     | Historial en SQLite                               | 7    |
//! | [`tui`]         | Panel interactivo con Ratatui                     | 8    |

pub mod cli;
pub mod core;
pub mod discovery;
pub mod fingerprint;
pub mod protocols;
pub mod reporting;
pub mod scanner;
pub mod security;
pub mod storage;
pub mod tui;
