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

const SKIP_BUSES: &[&str] = &[
    "clockevents",
    "clocksource",
    "container",
    "cpu",
    "edac",
    "event_source",
    "machinecheck",
    "memory",
    "node",
    "workqueue",
];

fn push_modalias_file(path: &Path, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    if let Ok(content) = fs::read_to_string(path) {
        let m = content.trim();
        if !m.is_empty() && seen.insert(m.to_string()) {
            out.push(m.to_string());
        }
    }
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
                push_modalias_file(&path, &mut seen, &mut out);
            }
        }
    }
    out
}

fn scan_buses(buses: &mut [(std::path::PathBuf, Vec<String>)]) {
    for (dir, aliases) in buses {
        let Ok(devices) = fs::read_dir(dir) else {
            continue;
        };
        for dev in devices.flatten() {
            if let Ok(content) = fs::read_to_string(dev.path().join("modalias"))
                && !content.trim().is_empty()
            {
                aliases.push(content.trim().to_owned());
            }
        }
    }
}

fn collect_modaliases_from_sys_root(sys_root: &Path) -> Vec<String> {
    let bus_dir = sys_root.join("bus");
    if !bus_dir.is_dir() {
        return collect_sysfs_modaliases(&sys_root.join("devices"));
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut buses: Vec<_> = fs::read_dir(bus_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|bus| {
            !bus.file_name()
                .to_str()
                .is_some_and(|name| SKIP_BUSES.contains(&name))
        })
        .map(|bus| (bus.path().join("devices"), Vec::new()))
        .collect();

    // Keep bus order when merging so scheduling cannot affect module selection.
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let chunk_size = buses.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| {
        let mut chunks = buses.chunks_mut(chunk_size);
        let first = chunks.next();
        for chunk in chunks {
            scope.spawn(|| scan_buses(chunk));
        }
        if let Some(chunk) = first {
            scan_buses(chunk);
        }
    });
    for (_, aliases) in buses {
        out.extend(
            aliases
                .into_iter()
                .filter(|alias| seen.insert(alias.clone())),
        );
    }

    push_modalias_file(
        &sys_root.join("devices/system/cpu/modalias"),
        &mut seen,
        &mut out,
    );
    push_modalias_file(
        &sys_root.join("devices/virtual/dmi/id/modalias"),
        &mut seen,
        &mut out,
    );

    out
}

pub fn detect_host_info(include_modaliases: bool) -> HostInfo {
    let loaded_modules = fs::read_to_string("/proc/modules")
        .map(|s| parse_proc_modules(&s))
        .unwrap_or_default();
    let root_fstype = fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|s| parse_root_fstype(&s));
    let modaliases = if include_modaliases {
        collect_modaliases_from_sys_root(Path::new("/sys"))
    } else {
        Vec::new()
    };

    HostInfo {
        loaded_modules,
        root_fstype,
        modaliases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_temp_sys(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rooster_host_test_{}_{}",
            std::process::id(),
            label
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_proc_modules_and_mounts() {
        let mods = "nvme 61440 2 - Live 0x0\next4 1064960 1 - Live 0x0\n";
        let set = parse_proc_modules(mods);
        assert!(set.contains("nvme"));
        assert!(set.contains("ext4"));

        let mounts = "rootfs / rootfs rw 0 0\n/dev/nvme0n1p2 / ext4 rw,noatime 0 0\n";
        assert_eq!(parse_root_fstype(mounts).as_deref(), Some("ext4"));
    }

    #[test]
    fn collects_modaliases_from_bus_and_non_bus_paths_with_dedup() {
        let sys = make_temp_sys("bus_scan");
        fs::create_dir_all(sys.join("bus/pci/devices/0000:00:01.0")).unwrap();
        fs::create_dir_all(sys.join("bus/pci/devices/0000:00:02.0")).unwrap();
        fs::create_dir_all(sys.join("bus/memory/devices/memory0")).unwrap();
        fs::create_dir_all(sys.join("bus/clockevents/devices/clockevent0")).unwrap();
        fs::create_dir_all(sys.join("devices/system/cpu")).unwrap();
        fs::create_dir_all(sys.join("devices/virtual/dmi/id")).unwrap();

        fs::write(
            sys.join("bus/pci/devices/0000:00:01.0/modalias"),
            "pci:v00008086d00001234\n",
        )
        .unwrap();
        fs::write(
            sys.join("bus/pci/devices/0000:00:02.0/modalias"),
            "pci:v00008086d00001234\n",
        )
        .unwrap();
        fs::write(
            sys.join("bus/memory/devices/memory0/modalias"),
            "should:be_skipped\n",
        )
        .unwrap();
        fs::write(
            sys.join("bus/clockevents/devices/clockevent0/modalias"),
            "should:also_be_skipped\n",
        )
        .unwrap();
        fs::write(
            sys.join("devices/system/cpu/modalias"),
            "cpu:type:x86,ven0002fam0017mod0071:feature:,0000\n",
        )
        .unwrap();
        fs::write(
            sys.join("devices/virtual/dmi/id/modalias"),
            "dmi:bvnTest:svnTest:\n",
        )
        .unwrap();

        for bus in ["spi", "i2c", "usb", "platform", "virtio"] {
            let dir = sys.join("bus").join(bus).join("devices/0");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("modalias"), "shared:device").unwrap();
        }

        let aliases = collect_modaliases_from_sys_root(&sys);
        assert_eq!(aliases.len(), 4);
        assert!(aliases.contains(&"shared:device".to_string()));
        assert!(aliases.contains(&"pci:v00008086d00001234".to_string()));
        assert!(aliases.contains(&"cpu:type:x86,ven0002fam0017mod0071:feature:,0000".to_string()));
        assert!(aliases.contains(&"dmi:bvnTest:svnTest:".to_string()));
        assert!(!aliases.iter().any(|a| a.starts_with("should:")));

        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn falls_back_to_devices_walk_when_bus_absent() {
        let sys = make_temp_sys("fallback_walk");
        fs::create_dir_all(sys.join("devices/pci0000:00/0000:00:01.0")).unwrap();
        fs::write(
            sys.join("devices/pci0000:00/0000:00:01.0/modalias"),
            "pci:v00001AF4d00001001\n",
        )
        .unwrap();

        let aliases = collect_modaliases_from_sys_root(&sys);
        assert_eq!(aliases, vec!["pci:v00001AF4d00001001".to_string()]);

        let _ = fs::remove_dir_all(&sys);
    }
}
