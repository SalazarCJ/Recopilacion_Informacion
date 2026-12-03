//! Comandos sobre el historial: `report`, `history` y `diff`. No generan tráfico.

use std::io::Write;

use super::args::{DiffArgs, HistoryArgs, ReportArgs, ReportFormat};
use super::{Options, open_store, output};
use crate::core::NetHunterError;
use crate::reporting::{self, Format, diff};
use crate::storage::Store;

async fn store(opts: &Options) -> crate::core::Result<Store> {
    open_store(opts.db.as_deref(), true)
        .await?
        .ok_or_else(|| NetHunterError::Storage("historial no disponible".into()))
}

/// `nethunter report`.
pub(super) async fn report(args: &ReportArgs, opts: &Options) -> anyhow::Result<()> {
    let store = store(opts).await?;
    let id = match args.audit {
        Some(id) => id,
        None => store.latest_id().await?.ok_or_else(|| {
            NetHunterError::Storage("el historial está vacío; ejecute antes una auditoría".into())
        })?,
    };
    let report = store.load(id).await?;
    let format = match args.format {
        ReportFormat::Html => Format::Html,
        ReportFormat::Json => Format::Json,
    };
    let content = reporting::render(&report, format, Some(id)).map_err(std::io::Error::other)?;
    match &args.out {
        Some(path) => {
            std::fs::write(path, content)?;
            eprintln!(
                "Informe de la auditoría #{id} escrito en {}",
                path.display()
            );
        }
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(content.as_bytes())?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// `nethunter history`.
pub(super) async fn list(args: &HistoryArgs, opts: &Options) -> anyhow::Result<()> {
    let store = store(opts).await?;
    if args.operations {
        output::print_operations(&store.operations(args.limit).await?, opts.json)?;
    } else {
        output::print_history(&store.list(args.limit).await?, opts.json)?;
    }
    Ok(())
}

/// `nethunter diff`.
pub(super) async fn diff(args: &DiffArgs, opts: &Options) -> anyhow::Result<()> {
    let store = store(opts).await?;
    let old = store.load(args.old).await?;
    let new = store.load(args.new).await?;
    if old.targets != new.targets {
        tracing::warn!(
            "las auditorías cubren objetivos distintos ({} frente a {}): la comparación puede ser engañosa",
            old.targets.join(","),
            new.targets.join(",")
        );
    }
    output::print_diff(&diff::compare(&old, &new), args.old, args.new, opts.json)?;
    Ok(())
}
