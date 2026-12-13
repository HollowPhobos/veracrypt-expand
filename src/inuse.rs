use std::fs;
use std::path::Path;
use std::process::Command;

pub fn users(container: &Path) -> Vec<String> {
    let Ok(target) = fs::canonicalize(container) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    loop_devices(&target, &mut found);
    veracrypt_list(&target, &mut found);
    open_fds(&target, &mut found);
    found
}

fn loop_devices(target: &Path, found: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let backing = entry.path().join("loop/backing_file");
        if let Ok(s) = fs::read_to_string(&backing)
            && Path::new(s.trim_end()) == target
        {
            found.push(format!("attached to /dev/{}", name.to_string_lossy()));
        }
    }
}

fn veracrypt_list(target: &Path, found: &mut Vec<String>) {
    let Ok(out) = Command::new("veracrypt")
        .args(["--text", "--list", "--non-interactive"])
        .output()
    else {
        return;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((_, rest)) = line.split_once(": ") else {
            continue;
        };
        let Some(path) = rest.split(' ').next() else {
            continue;
        };
        if fs::canonicalize(path).ok().as_deref() == Some(target) {
            found.push(format!("mounted by VeraCrypt ({})", line.trim()));
        }
    }
}

fn open_fds(target: &Path, found: &mut Vec<String>) {
    let own = std::process::id().to_string();
    let Ok(procs) = fs::read_dir("/proc") else {
        return;
    };
    for p in procs.flatten() {
        let pid = p.file_name().to_string_lossy().into_owned();
        if pid == own || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if fs::read_link(fd.path()).ok().as_deref() == Some(target) {
                let comm = fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                found.push(format!("open in process {pid} ({})", comm.trim()));
                break;
            }
        }
    }
}
