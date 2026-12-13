use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::crc::Crc32;

const LEGACY_POOL_SIZE: usize = 64;
pub const MAX_PASSWORD: usize = 128;
const MAX_PROCESSED: u64 = 1024 * 1024;

pub fn apply(password: &[u8], keyfiles: &[PathBuf]) -> Result<Zeroizing<Vec<u8>>> {
    if password.len() > MAX_PASSWORD {
        bail!("password is longer than VeraCrypt's maximum of {MAX_PASSWORD} bytes");
    }
    if keyfiles.is_empty() {
        if password.is_empty() {
            bail!("an empty password needs at least one keyfile");
        }
        return Ok(Zeroizing::new(password.to_vec()));
    }

    let files = expand_directories(keyfiles)?;
    let pool_size = if password.len() <= LEGACY_POOL_SIZE {
        LEGACY_POOL_SIZE
    } else {
        MAX_PASSWORD
    };
    let mut pool = Zeroizing::new(vec![0u8; pool_size]);
    pool[..password.len()].copy_from_slice(password);

    for file in &files {
        mix(&mut pool, file)?;
    }
    Ok(pool)
}

fn expand_directories(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found = 0;
            for entry in fs::read_dir(p)
                .with_context(|| format!("reading keyfile directory {}", p.display()))?
            {
                let entry = entry?;
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                if entry.path().is_file() {
                    out.push(entry.path());
                    found += 1;
                }
            }
            if found == 0 {
                bail!("keyfile directory {} contains no usable files", p.display());
            }
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

fn mix(pool: &mut [u8], path: &Path) -> Result<()> {
    let mut file =
        fs::File::open(path).with_context(|| format!("opening keyfile {}", path.display()))?;
    let mut crc = Crc32::new();
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut pos = 0;
    let mut total: u64 = 0;

    'read: loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading keyfile {}", path.display()))?;
        if n == 0 {
            break;
        }
        for &byte in &buf[..n] {
            let reg = crc.process(byte);
            for shift in [24, 16, 8, 0] {
                pool[pos] = pool[pos].wrapping_add((reg >> shift) as u8);
                pos += 1;
            }
            if pos >= pool.len() {
                pos = 0;
            }
            total += 1;
            if total >= MAX_PROCESSED {
                break 'read;
            }
        }
    }

    if total == 0 {
        bail!("keyfile {} is empty", path.display());
    }
    Ok(())
}
