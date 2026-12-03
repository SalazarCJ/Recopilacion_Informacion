//! Persistencia (fase 7): historial de auditorías y registro de operaciones en SQLite.
//!
//! - `audits`: cada operación ejecutada, con columnas de resumen para listar rápido y el
//!   [`ScanReport`] completo en JSON (`report_json`) para regenerar informes y comparar.
//! - `operations`: registro de todas las operaciones solicitadas (también simulaciones,
//!   rechazos por alcance y errores) para trazabilidad de la auditoría.
//!
//! Ubicación por defecto: `$XDG_DATA_HOME/nethunter/nethunter.db` o
//! `~/.local/share/nethunter/nethunter.db`; se puede cambiar con `--db` o `NETHUNTER_DB`.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use crate::core::error::{NetHunterError, Result};
use crate::core::model::{ScanReport, Severity};
use crate::security::risk;

/// Versión del esquema (PRAGMA user_version).
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audits (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   TEXT    NOT NULL,
    finished_at  TEXT    NOT NULL,
    command      TEXT    NOT NULL,
    targets      TEXT    NOT NULL,
    hosts_up     INTEGER NOT NULL,
    open_ports   INTEGER NOT NULL,
    findings     INTEGER NOT NULL,
    risk_score   INTEGER NOT NULL,
    risk_level   TEXT    NOT NULL,
    interrupted  INTEGER NOT NULL,
    report_json  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS audits_started ON audits(started_at);
CREATE TABLE IF NOT EXISTS operations (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT    NOT NULL,
    command  TEXT    NOT NULL,
    targets  TEXT    NOT NULL,
    scope    TEXT    NOT NULL,
    dry_run  INTEGER NOT NULL,
    outcome  TEXT    NOT NULL,
    audit_id INTEGER REFERENCES audits(id) ON DELETE SET NULL
);
";

/// Resumen de una auditoría del historial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditSummary {
    /// Identificador.
    pub id: i64,
    /// Inicio.
    pub started_at: DateTime<Utc>,
    /// Comando.
    pub command: String,
    /// Objetivos.
    pub targets: String,
    /// Hosts activos.
    pub hosts_up: i64,
    /// Puertos abiertos.
    pub open_ports: i64,
    /// Hallazgos.
    pub findings: i64,
    /// Puntuación de riesgo 0–100.
    pub risk_score: i64,
    /// Nivel de riesgo.
    pub risk_level: String,
    /// Operación cancelada.
    pub interrupted: bool,
}

/// Entrada del registro de operaciones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operation {
    /// Momento.
    pub at: DateTime<Utc>,
    /// Comando.
    pub command: String,
    /// Objetivos solicitados.
    pub targets: String,
    /// Alcance aplicado.
    pub scope: String,
    /// Simulación (`--dry-run`).
    pub dry_run: bool,
    /// Resultado (`completado`, `rechazado: …`, `error: …`).
    pub outcome: String,
    /// Auditoría guardada, si la hubo.
    pub audit_id: Option<i64>,
}

/// Historial de auditorías.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
    path: PathBuf,
}

fn storage_error(err: impl std::fmt::Display) -> NetHunterError {
    NetHunterError::Storage(err.to_string())
}

impl Store {
    /// Ruta por defecto según XDG, si se puede determinar.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })?;
        Some(base.join("nethunter").join("nethunter.db"))
    }

    /// Abre (o crea) la base de datos y aplica el esquema.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`] si no se puede crear o abrir.
    pub async fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let options = SqliteConnectOptions::from_str("sqlite:")
            .map_err(storage_error)?
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .map_err(|err| NetHunterError::Storage(format!("{}: {err}", path.display())))?;
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&pool)
            .await
            .map_err(storage_error)?;
        if version > SCHEMA_VERSION {
            return Err(NetHunterError::Storage(format!(
                "el historial usa un esquema más nuevo ({version}); actualice NetHunter"
            )));
        }
        sqlx::raw_sql(SCHEMA)
            .execute(&pool)
            .await
            .map_err(storage_error)?;
        sqlx::raw_sql(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .execute(&pool)
            .await
            .map_err(storage_error)?;
        Ok(Self {
            pool,
            path: path.to_owned(),
        })
    }

    /// Ruta del archivo.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Guarda una auditoría y devuelve su identificador.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`].
    pub async fn save(&self, report: &ScanReport) -> Result<i64> {
        let json = serde_json::to_string(report).map_err(storage_error)?;
        let risk = risk::score(&report.findings);
        let id = sqlx::query(
            "INSERT INTO audits (started_at, finished_at, command, targets, hosts_up, open_ports,
                                 findings, risk_score, risk_level, interrupted, report_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(report.started_at.to_rfc3339())
        .bind(report.finished_at.to_rfc3339())
        .bind(&report.command)
        .bind(report.targets.join(","))
        .bind(i64::try_from(report.hosts_up().count()).unwrap_or(i64::MAX))
        .bind(i64::try_from(report.open_port_count()).unwrap_or(i64::MAX))
        .bind(i64::try_from(report.findings.len()).unwrap_or(i64::MAX))
        .bind(i64::from(risk.score))
        .bind(severity_key(risk.level))
        .bind(report.interrupted)
        .bind(json)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?
        .last_insert_rowid();
        Ok(id)
    }

    /// Auditorías más recientes primero.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`].
    pub async fn list(&self, limit: u32) -> Result<Vec<AuditSummary>> {
        let rows = sqlx::query(
            "SELECT id, started_at, command, targets, hosts_up, open_ports, findings,
                    risk_score, risk_level, interrupted
             FROM audits ORDER BY id DESC LIMIT ?",
        )
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_error)?;
        rows.iter()
            .map(|row| {
                Ok(AuditSummary {
                    id: row.try_get("id").map_err(storage_error)?,
                    started_at: parse_time(
                        &row.try_get::<String, _>("started_at")
                            .map_err(storage_error)?,
                    )?,
                    command: row.try_get("command").map_err(storage_error)?,
                    targets: row.try_get("targets").map_err(storage_error)?,
                    hosts_up: row.try_get("hosts_up").map_err(storage_error)?,
                    open_ports: row.try_get("open_ports").map_err(storage_error)?,
                    findings: row.try_get("findings").map_err(storage_error)?,
                    risk_score: row.try_get("risk_score").map_err(storage_error)?,
                    risk_level: row.try_get("risk_level").map_err(storage_error)?,
                    interrupted: row.try_get("interrupted").map_err(storage_error)?,
                })
            })
            .collect()
    }

    /// Carga una auditoría completa.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::AuditNotFound`] o [`NetHunterError::Storage`].
    pub async fn load(&self, id: i64) -> Result<ScanReport> {
        let json: Option<String> =
            sqlx::query_scalar("SELECT report_json FROM audits WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_error)?;
        let json = json.ok_or(NetHunterError::AuditNotFound(id))?;
        serde_json::from_str(&json).map_err(|err| {
            NetHunterError::Storage(format!("la auditoría #{id} no se puede leer: {err}"))
        })
    }

    /// Identificador de la auditoría más reciente.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`].
    pub async fn latest_id(&self) -> Result<Option<i64>> {
        sqlx::query_scalar("SELECT MAX(id) FROM audits")
            .fetch_one(&self.pool)
            .await
            .map_err(storage_error)
    }

    /// Registra una operación.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`].
    pub async fn log_operation(&self, op: &Operation) -> Result<()> {
        sqlx::query(
            "INSERT INTO operations (at, command, targets, scope, dry_run, outcome, audit_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(op.at.to_rfc3339())
        .bind(&op.command)
        .bind(&op.targets)
        .bind(&op.scope)
        .bind(op.dry_run)
        .bind(&op.outcome)
        .bind(op.audit_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// Operaciones más recientes primero.
    ///
    /// # Errors
    ///
    /// [`NetHunterError::Storage`].
    pub async fn operations(&self, limit: u32) -> Result<Vec<Operation>> {
        let rows = sqlx::query(
            "SELECT at, command, targets, scope, dry_run, outcome, audit_id
             FROM operations ORDER BY id DESC LIMIT ?",
        )
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_error)?;
        rows.iter()
            .map(|row| {
                Ok(Operation {
                    at: parse_time(&row.try_get::<String, _>("at").map_err(storage_error)?)?,
                    command: row.try_get("command").map_err(storage_error)?,
                    targets: row.try_get("targets").map_err(storage_error)?,
                    scope: row.try_get("scope").map_err(storage_error)?,
                    dry_run: row.try_get("dry_run").map_err(storage_error)?,
                    outcome: row.try_get("outcome").map_err(storage_error)?,
                    audit_id: row.try_get("audit_id").map_err(storage_error)?,
                })
            })
            .collect()
    }
}

fn parse_time(text: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(storage_error)
}

const fn severity_key(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::Stage;
    use crate::core::model::{
        Finding, FindingStatus, Host, HostStatus, NetworkContext, PortResult,
    };
    use std::net::Ipv4Addr;

    fn temp_db(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nethunter-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("historial.db")
    }

    fn report(command: &str) -> ScanReport {
        let mut host = Host::new(Ipv4Addr::new(10, 0, 0, 1), HostStatus::Up);
        host.ports.push(PortResult::open(22, Some(1)));
        ScanReport {
            schema_version: 1,
            tool_version: "0.1.0".into(),
            command: command.into(),
            targets: vec!["10.0.0.0/24".into()],
            started_at: Utc::now(),
            finished_at: Utc::now(),
            interrupted: false,
            stages: vec![Stage::Discovery, Stage::PortScan],
            network: NetworkContext::default(),
            hosts_probed: 254,
            ports_per_host: 100,
            hosts: vec![host],
            findings: vec![Finding {
                id: "NH-SVC-001".into(),
                title: "Telnet".into(),
                description: String::new(),
                severity: Severity::High,
                status: FindingStatus::Confirmed,
                host: Ipv4Addr::new(10, 0, 0, 1),
                port: Some(23),
                evidence: vec![],
                cves: vec![],
                recommendation: String::new(),
            }],
            warnings: vec![],
        }
    }

    #[tokio::test]
    async fn guarda_lista_y_carga() {
        let path = temp_db("ciclo");
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.latest_id().await.unwrap(), None);
        let first = store.save(&report("scan")).await.unwrap();
        let second = store.save(&report("audit")).await.unwrap();
        assert!(second > first);

        let list = store.list(10).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].id, list[0].command.as_str()), (second, "audit"));
        assert_eq!(
            (list[0].hosts_up, list[0].open_ports, list[0].findings),
            (1, 1, 1)
        );
        assert_eq!(
            (list[0].risk_score, list[0].risk_level.as_str()),
            (20, "high")
        );

        let loaded = store.load(first).await.unwrap();
        assert_eq!(loaded.command, "scan");
        assert_eq!(loaded.hosts[0].ports[0].port, 22);
        assert!(matches!(
            store.load(999).await,
            Err(NetHunterError::AuditNotFound(999))
        ));
        assert_eq!(store.latest_id().await.unwrap(), Some(second));

        // Reabrir conserva los datos y no reaplica nada incompatible.
        drop(store);
        let reopened = Store::open(&path).await.unwrap();
        assert_eq!(reopened.list(10).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn registro_de_operaciones() {
        let store = Store::open(&temp_db("operaciones")).await.unwrap();
        let op = Operation {
            at: Utc::now(),
            command: "scan".into(),
            targets: "8.8.8.8".into(),
            scope: "redes privadas".into(),
            dry_run: false,
            outcome: "rechazado: objetivo no autorizado".into(),
            audit_id: None,
        };
        store.log_operation(&op).await.unwrap();
        let ops = store.operations(5).await.unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].outcome, op.outcome);
    }

    #[test]
    fn ruta_por_defecto() {
        if let Some(path) = Store::default_path() {
            assert!(path.ends_with("nethunter/nethunter.db"));
        }
    }
}
