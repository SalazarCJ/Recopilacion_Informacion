//! Núcleo de NetHunter: tipos de dominio, validación, política de alcance y motor.
//!
//! Salvo [`engine`], que orquesta los módulos de cada etapa, el núcleo no depende de ningún
//! otro módulo del crate. El resto de módulos depende de él.

pub mod config;
pub mod engine;
pub mod error;
pub mod model;
pub mod ports;
pub mod progress;
pub mod scope;
pub mod target;
pub mod throttle;

pub use config::ScanConfig;
pub use engine::{Engine, ScanPlan, ScanRequest, Stage};
pub use error::{ExitStatus, NetHunterError, Result};
pub use ports::PortList;
pub use progress::Progress;
pub use scope::Scope;
pub use target::TargetSpec;
