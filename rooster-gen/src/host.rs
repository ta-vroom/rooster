use rooster_common::kmod::normalize_mod_name;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct HostInfo {
    pub loaded_modules: HashSet<String>,
    pub root_fstype: Option<String>,
    pub modaliases: Vec<String>,
}

pub fn detect_kernel_version() -> io::Result<String> {
    let raw = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    Ok(raw.trim().to_string())
}

pub fn parse_proc_modules(content: &str) -> HashSet<String> {
    content
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(normalize_mod_name)
        .collect()
}

pub fn parse_root_fstype(proc_mounts: &str) -> Option<String> {
    for line in proc_mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next()?;
        let Some(mountpoint) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        if mountpoint == "/" && fstype != "rootfs" {
            return Some(fstype.to_string());
        }
    }
    None
}

fn collect_sysfs_modaliases(sys_devices: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![sys_devices.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() && entry.file_name() == "modalias" {
                if let Ok(content) = fs::read_to_string(&path) {
                    let m = content.trim().to_string();
                    if !m.is_empty() && seen.insert(m.clone()) {
                        out.push(m);
                    }
                }
            }
        }
    }
    out
}

pub fn detect_host_info() -> HostInfo {
    let loaded_modules = fs::read_to_string("/proc/modules")
        .map(|s| parse_proc_modules(&s))
        .unwrap_or_default();
    let root_fstype = fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|s| parse_root_fstype(&s));
    let modaliases = collect_sysfs_modaliases(Path::new("/sys/devices"));

    HostInfo {
        loaded_modules,
        root_fstype,
        modaliases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_modules_and_mounts() {
        let mods = "nvme 61440 2 - Live 0x0\next4 1064960 1 - Live 0x0\n";
        let set = parse_proc_modules(mods);
        assert!(set.contains("nvme"));
        assert!(set.contains("ext4"));

        let mounts = "rootfs / rootfs rw 0 0\n/dev/nvme0n1p2 / ext4 rw,noatime 0 0\n";
        assert_eq!(parse_root_fstype(mounts).as_deref(), Some("ext4"));
    }
}
