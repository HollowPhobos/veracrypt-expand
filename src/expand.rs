use std::fs::{File, FileTimes, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::header::{HEADER_SIZE, Header, SALT_SIZE};
use crate::kdf::Prf;
use crate::log;

pub const HEADER_GROUP_SIZE: u64 = 128 * 1024;
const RESERVED_SIZE: u64 = 2 * HEADER_GROUP_SIZE;
const MIN_GROWTH: u64 = 64 * 1024;
const MAX_VOLUME_SIZE: u64 = 1 << 50;
const CHUNK: usize = 4 * 1024 * 1024;

pub struct Request<'a> {
    pub path: &'a Path,
    pub password: &'a [u8],
    pub pim: u32,
    pub prfs: &'a [Prf],
    pub new_size: NewSize,
    pub quick: bool,
}

#[derive(Clone, Copy)]
pub enum NewSize {
    Absolute(u64),
    Grow(u64),
}

pub struct Plan {
    file: File,
    header: Header,
    old_size: u64,
    new_size: u64,
    times: (std::time::SystemTime, std::time::SystemTime),
    quick: bool,
}

impl Plan {
    pub fn summary(&self) -> String {
        format!(
            "  algorithm   {}\n  KDF         {}\n  sector size {}\n  container   {} -> {}\n  data area   {} -> {}{}",
            self.header.algorithm.name,
            self.header.prf.name(),
            self.header.sector_size,
            human(self.old_size),
            human(self.new_size),
            human(self.header.volume_size),
            human(self.new_size - RESERVED_SIZE),
            if self.quick {
                "\n  new space   left unfilled (--quick)"
            } else {
                ""
            },
        )
    }

    pub fn master_key_vulnerable(&self) -> bool {
        self.header.master_key_vulnerable()
    }
}

pub fn prepare(req: &Request) -> Result<Plan> {
    let file = open(req.path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "{} is not a regular file; only file containers are supported",
            req.path.display()
        );
    }
    lock(&file)?;

    let old_size = meta.len();
    log!(
        "opened {} ({} bytes), exclusive lock taken",
        req.path.display(),
        old_size
    );
    let mut raw = [0u8; HEADER_SIZE];
    file.read_exact_at(&mut raw, 0)
        .context("reading the volume header")?;

    let Some(header) = Header::decrypt(&raw, req.password, req.pim, req.prfs)? else {
        bail!(
            "could not decrypt the volume header: wrong password, keyfiles, PIM or KDF, or not a VeraCrypt volume \
             (a hidden volume's password does not work here: hidden volumes cannot be expanded)"
        );
    };
    log!(
        "header: {} / {}, format v{}, sector size {}, data area {} bytes, area start {}, flags {:#x}",
        header.algorithm.name,
        header.prf.name(),
        header.version,
        header.sector_size,
        header.volume_size,
        header.encrypted_area_start,
        header.flags
    );
    header.check_supported()?;

    if header.volume_size + RESERVED_SIZE != old_size {
        bail!(
            "container is {} bytes but the header describes {} bytes; \
             if an earlier expansion was interrupted before the headers were written, \
             truncate the file back to {} bytes and retry",
            old_size,
            header.volume_size + RESERVED_SIZE,
            header.volume_size + RESERVED_SIZE
        );
    }

    let new_size = match req.new_size {
        NewSize::Absolute(n) => n,
        NewSize::Grow(n) => old_size.checked_add(n).context("size overflow")?,
    };
    let sector = header.sector_size as u64;
    if new_size % sector != 0 {
        bail!(
            "new size {} is not a multiple of the volume's sector size {}",
            new_size,
            sector
        );
    }
    if new_size > MAX_VOLUME_SIZE {
        bail!("new size exceeds VeraCrypt's limit of 1 PiB");
    }
    if new_size < old_size + MIN_GROWTH {
        bail!(
            "new size must be at least 64 KiB larger than the current {} ({} bytes); shrinking is not supported",
            human(old_size),
            old_size
        );
    }
    check_free_space(&file, new_size - old_size)?;
    log!(
        "plan: container {} -> {} bytes, data area {} -> {} bytes",
        old_size,
        new_size,
        header.volume_size,
        new_size - RESERVED_SIZE
    );

    Ok(Plan {
        file,
        times: (meta.accessed()?, meta.modified()?),
        header,
        old_size,
        new_size,
        quick: req.quick,
    })
}

pub fn run(mut plan: Plan, password: &[u8], pim: u32) -> Result<()> {
    let result = run_steps(&mut plan, password, pim);

    let (atime, mtime) = plan.times;
    let restored = plan
        .file
        .set_times(FileTimes::new().set_accessed(atime).set_modified(mtime))
        .and_then(|_| plan.file.sync_all());
    match &restored {
        Ok(()) => log!(
            "timestamps restored (atime {}, mtime {})",
            epoch(atime),
            epoch(mtime)
        ),
        Err(e) => log!("restoring timestamps failed: {e}"),
    }
    result?;
    restored.context("restoring the container's timestamps")?;
    log!("expansion complete");
    Ok(())
}

fn run_steps(plan: &mut Plan, password: &[u8], pim: u32) -> Result<()> {
    let Plan {
        ref file,
        old_size,
        new_size,
        quick,
        ..
    } = *plan;

    let fill = (|| -> Result<()> {
        let t = Instant::now();
        allocate(file, old_size, new_size - old_size)?;
        log!(
            "allocated [{}, {}) in {:.2?}",
            old_size,
            new_size,
            t.elapsed()
        );
        let fill_start = if quick {
            new_size - HEADER_GROUP_SIZE
        } else {
            old_size
        };
        if quick {
            log!(
                "quick mode: [{}, {}) left as allocated",
                old_size,
                fill_start
            );
        }
        fill_random(file, fill_start, new_size, "filling new space")?;
        file.sync_all().context("syncing filled space")?;
        log!("synced filled space");
        Ok(())
    })();
    if let Err(e) = fill {
        log!("fill failed: {e:#}; truncating back to {old_size} bytes");
        let restored = file.set_len(old_size).and_then(|_| file.sync_all());
        log!(
            "truncate back: {}",
            match &restored {
                Ok(()) => "ok".to_string(),
                Err(r) => format!("failed: {r}"),
            }
        );
        return Err(match restored {
            Ok(()) => e.context("expansion aborted; the container was restored to its old size"),
            Err(r) => e.context(format!("expansion aborted, and truncating back to {old_size} bytes failed too ({r}); the volume is intact, truncate it by hand")),
        });
    }

    let new_data = new_size - RESERVED_SIZE;
    plan.header.volume_size = new_data;
    plan.header.encrypted_area_length = new_data;

    let backup_offset = new_size - HEADER_GROUP_SIZE;
    eprintln!("writing backup header");
    write_header(&plan.header, file, backup_offset, password, pim).with_context(|| {
        format!("the old primary header is intact; truncate the container back to {old_size} bytes to undo")
    })?;
    eprintln!("writing primary header");
    write_header(&plan.header, file, 0, password, pim).context(
        "the new backup header is in place; if the volume no longer opens, restore its header from the \
         embedded backup (VeraCrypt: Tools > Restore Volume Header)",
    )?;

    fill_random(
        file,
        old_size - HEADER_GROUP_SIZE,
        old_size,
        "overwriting old backup header",
    )?;
    file.sync_all()
        .context("syncing after overwriting the old backup header")?;
    log!(
        "old backup header group [{}, {}) overwritten and synced",
        old_size - HEADER_GROUP_SIZE,
        old_size
    );
    Ok(())
}

fn write_header(
    header: &Header,
    file: &File,
    offset: u64,
    password: &[u8],
    pim: u32,
) -> Result<()> {
    let mut salt = [0u8; SALT_SIZE];
    getrandom::fill(&mut salt).map_err(|e| anyhow::anyhow!("random salt: {e}"))?;
    let t = Instant::now();
    let key = header.prf.derive(password, &salt, pim)?;
    log!(
        "header key for offset {offset} derived with {} in {:.2?}",
        header.prf.name(),
        t.elapsed()
    );
    let raw = header.encrypt(&salt, &key);
    file.write_all_at(&raw[..], offset)
        .with_context(|| format!("writing header at offset {offset}"))?;
    file.sync_all().context("syncing header")?;
    log!("header written at offset {offset} and synced");
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            HEADER_SIZE as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        )
    };

    let mut back = Zeroizing::new([0u8; HEADER_SIZE]);
    file.read_exact_at(&mut back[..], offset)
        .context("reading header back")?;
    let ok = Header::decrypt_with_key(&back, &key, header.prf).is_some_and(|h| {
        h.volume_size == header.volume_size && h.master_keys[..] == header.master_keys[..]
    });
    if !ok {
        bail!("header written at offset {offset} does not read back correctly");
    }
    log!("header at offset {offset} read back and verified");
    Ok(())
}

fn open(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    match opts.clone().custom_flags(libc::O_NOATIME).open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            log!("O_NOATIME not permitted (not the file's owner); reading may update atime");
            opts.open(path)
                .with_context(|| format!("opening {}", path.display()))
        }
        Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
    }
}

fn lock(file: &File) -> Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("the container is locked by another process");
    }
    Ok(())
}

fn check_free_space(file: &File, needed: u64) -> Result<()> {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(file.as_raw_fd(), &mut st) } != 0 {
        return Ok(());
    }
    let available = st.f_bavail as u64 * st.f_frsize as u64;
    log!("free space on host filesystem: {available} bytes, needed {needed}");
    if available < needed {
        bail!(
            "not enough free space: need {}, {} available",
            human(needed),
            human(available)
        );
    }
    Ok(())
}

fn allocate(file: &File, offset: u64, len: u64) -> Result<()> {
    let r = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            0,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EOPNOTSUPP) {
        log!("fallocate unsupported here; growing with set_len instead");
        return file.set_len(offset + len).context("growing the container");
    }
    Err(err).context("allocating space for the container")
}

fn fill_random(file: &File, start: u64, end: u64, what: &str) -> Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let total = end - start;
    let mut pos = start;
    let mut last_report = Instant::now();
    let t = Instant::now();
    log!("{what}: [{start}, {end}) begins");
    while pos < end {
        let n = ((end - pos) as usize).min(CHUNK);
        getrandom::fill(&mut buf[..n]).map_err(|e| anyhow::anyhow!("random data: {e}"))?;
        file.write_all_at(&buf[..n], pos)
            .with_context(|| format!("{what} at offset {pos}"))?;
        pos += n as u64;
        if last_report.elapsed() > Duration::from_secs(1) || pos == end {
            eprint!(
                "\r{what}: {:5.1}%",
                (pos - start) as f64 * 100.0 / total as f64
            );
            let _ = std::io::stderr().flush();
            last_report = Instant::now();
        }
    }
    eprintln!();
    let secs = t.elapsed().as_secs_f64();
    log!(
        "{what}: [{start}, {end}) done in {secs:.2}s ({:.1} MiB/s)",
        total as f64 / (1 << 20) as f64 / secs.max(1e-9)
    );
    Ok(())
}

fn epoch(t: std::time::SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    format!("{}.{:09}", d.as_secs(), d.subsec_nanos())
}

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.2} {}", UNITS[u])
    }
}

pub fn parse_size(s: &str) -> Result<NewSize> {
    let (grow, rest) = match s.strip_prefix('+') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let rest = rest.trim();
    let split = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (num, unit) = rest.split_at(split);
    let n: u64 = num.parse().with_context(|| format!("invalid size '{s}'"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1 << 10,
        "m" | "mib" => 1 << 20,
        "g" | "gib" => 1 << 30,
        "t" | "tib" => 1 << 40,
        _ => bail!("unknown size unit in '{s}' (use K, M, G or T, binary)"),
    };
    let bytes = n
        .checked_mul(mult)
        .with_context(|| format!("size '{s}' overflows"))?;
    Ok(if grow {
        NewSize::Grow(bytes)
    } else {
        NewSize::Absolute(bytes)
    })
}
