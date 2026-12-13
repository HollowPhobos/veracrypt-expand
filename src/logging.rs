use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result};

struct Logger {
    verbose: bool,
    file: Option<Mutex<File>>,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

pub fn init(verbose: bool, path: Option<&Path>) -> Result<()> {
    let file = match path {
        Some(p) => Some(Mutex::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .with_context(|| format!("opening log file {}", p.display()))?,
        )),
        None => None,
    };
    let _ = LOGGER.set(Logger { verbose, file });
    Ok(())
}

pub fn write(message: &str) {
    let Some(logger) = LOGGER.get() else { return };
    let line = format!("{} {}\n", timestamp(), message);
    if logger.verbose {
        eprint!("{line}");
    }
    if let Some(f) = &logger.file
        && let Ok(mut f) = f.lock()
    {
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
}

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { $crate::logging::write(&format!($($arg)*)) };
}

fn timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as libc::time_t;
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return format!("{}.{:03}", now.as_secs(), now.subsec_millis());
        }
        let mut date = [0u8; 32];
        let mut zone = [0u8; 8];
        let n = libc::strftime(
            date.as_mut_ptr().cast(),
            date.len(),
            c"%Y-%m-%dT%H:%M:%S".as_ptr(),
            &tm,
        );
        let z = libc::strftime(zone.as_mut_ptr().cast(), zone.len(), c"%z".as_ptr(), &tm);
        format!(
            "{}.{:03}{}",
            String::from_utf8_lossy(&date[..n]),
            now.subsec_millis(),
            String::from_utf8_lossy(&zone[..z])
        )
    }
}
