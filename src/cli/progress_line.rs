//! Línea de progreso en stderr (solo si stderr es una terminal).

use std::io::Write;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::core::progress::{Progress, ProgressSnapshot};

const TICK: Duration = Duration::from_millis(250);

/// Tarea que redibuja la línea de progreso hasta que se llame a [`finish`].
pub struct Ticker {
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

/// Inicia la línea de progreso si `enabled`.
pub fn spawn(progress: Progress, enabled: bool) -> Ticker {
    let stop = CancellationToken::new();
    let task = enabled.then(|| {
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(TICK);
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = interval.tick() => draw(&progress.snapshot()),
                }
            }
            clear();
        })
    });
    Ticker { stop, task }
}

/// Detiene la línea de progreso y la borra.
pub async fn finish(ticker: Ticker) {
    ticker.stop.cancel();
    if let Some(task) = ticker.task {
        let _ = task.await;
    }
}

fn draw(snapshot: &ProgressSnapshot) {
    let Some(stage) = snapshot.stage else { return };
    let mut err = std::io::stderr().lock();
    let _ = write!(
        err,
        "\r\x1b[2K[{stage}] {}/{} ({}%) · {} encontrados",
        snapshot.done,
        snapshot.total,
        snapshot.percent(),
        snapshot.found
    );
    let _ = err.flush();
}

fn clear() {
    let mut err = std::io::stderr().lock();
    let _ = write!(err, "\r\x1b[2K");
    let _ = err.flush();
}
