//! occam D3D hook log: `occam.log` in `OCCAM_DIR` (or `OCCAM_DIR`), or `%LOCALAPPDATA%\occam` without it.
//! Never writes into the game's folder.

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct Log {
    start: Instant,
    file: Mutex<Option<File>>,
}

fn log_state() -> &'static Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    LOG.get_or_init(|| {
        let file = folder().and_then(|dir| {
            std::fs::create_dir_all(&dir).ok()?;
            File::create(dir.join("occam.log")).ok()
        });
        Log {
            start: Instant::now(),
            file: Mutex::new(file),
        }
    })
}

/// The folder the occam D3D hook writes to.
pub fn folder() -> Option<PathBuf> {
    match std::env::var_os("OCCAM_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        // Unit tests must not truncate a real application's default log.
        _ if cfg!(test) => {
            Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-log"))
        }
        _ => std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("occam")),
    }
}

/// Appends one line, prefixed with the seconds since the first line.
pub fn line(text: &str) {
    let log = log_state();
    let secs = log.start.elapsed().as_secs_f64();
    if let Ok(mut file) = log.file.lock()
        && let Some(file) = file.as_mut()
    {
        let _ = writeln!(file, "[{secs:10.3}] {text}");
        let _ = file.flush();
    }
}

/// `log!("format", args)`: a formatted [`line`].
macro_rules! log {
    ($($arg:tt)*) => { $crate::log::line(&format!($($arg)*)) };
}
pub(crate) use log;
