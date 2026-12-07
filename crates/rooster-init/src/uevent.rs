use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uevent {
    pub action: String,
    pub subsystem: String,
    pub devname: Option<String>,
    pub devtype: Option<String>,
    pub modalias: Option<String>,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub partname: Option<String>,
    pub partn: Option<u32>,
}

pub fn parse_uevent(buf: &[u8]) -> Uevent {
    let mut ev = Uevent::default();
    let mut first = true;
    for chunk in buf.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let Ok(line) = std::str::from_utf8(chunk) else {
            first = false;
            continue;
        };
        if first && !line.contains('=') {
            // Skip netlink header like "add@/devices/..."
            first = false;
            continue;
        }
        first = false;
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "ACTION" => ev.action = v.to_string(),
            "SUBSYSTEM" => ev.subsystem = v.to_string(),
            "DEVNAME" => ev.devname = Some(v.to_string()),
            "DEVTYPE" => ev.devtype = Some(v.to_string()),
            "MODALIAS" => ev.modalias = Some(v.to_string()),
            "MAJOR" => ev.major = v.parse().ok(),
            "MINOR" => ev.minor = v.parse().ok(),
            "PARTNAME" => ev.partname = Some(v.to_string()),
            "PARTN" => ev.partn = v.parse().ok(),
            _ => {}
        }
    }
    ev
}

fn open_netlink_socket() -> io::Result<OwnedFd> {
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // Best-effort 2 MiB receive buffer to avoid dropping coldplug bursts.
    let rcvbuf: libc::c_int = 2 * 1024 * 1024;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 1; // kernel uevents

    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

pub struct UeventListener {
    fd: Mutex<Option<OwnedFd>>,
    stop_coldplug: Arc<AtomicBool>,
}

impl UeventListener {
    pub fn new_lazy() -> Self {
        Self {
            fd: Mutex::new(None),
            stop_coldplug: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn ensure_started(&self) -> io::Result<libc::c_int> {
        let mut guard = self
            .fd
            .lock()
            .map_err(|_| io::Error::other("uevent listener mutex poisoned"))?;
        if let Some(ref fd) = *guard {
            return Ok(fd.as_raw_fd());
        }

        // Open and bind netlink socket before spawning coldplug so no events are missed.
        let fd = open_netlink_socket()?;
        let raw_fd = fd.as_raw_fd();
        *guard = Some(fd);
        drop(guard);

        let stop = Arc::clone(&self.stop_coldplug);
        thread::spawn(move || {
            trigger_coldplug(Path::new("/sys"), &stop);
        });

        Ok(raw_fd)
    }

    pub fn stop(&self) {
        self.stop_coldplug.store(true, Ordering::Relaxed);
    }

    pub fn poll_event(&self, timeout_ms: i32) -> io::Result<Option<Uevent>> {
        let raw_fd = self.ensure_started()?;
        let mut buf = [0u8; 8192];
        let n = unsafe { libc::recv(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n >= 0 {
            return Ok(Some(parse_uevent(&buf[..n as usize])));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }
        if timeout_ms == 0 {
            return Ok(None);
        }

        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if rc == 0 || (pfd.revents & libc::POLLIN) == 0 {
            return Ok(None);
        }

        let n = unsafe { libc::recv(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }

        Ok(Some(parse_uevent(&buf[..n as usize])))
    }
}

const PRIORITY_COLDPLUG_BUSES: &[&str] = &[
    "pci", "virtio", "nvme", "scsi", "usb", "hid", "acpi", "platform", "mmc",
];

const SKIP_COLDPLUG_BUSES: &[&str] = &[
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

fn trigger_bus_devices(bus_dir: &Path, stop: &AtomicBool) {
    let devices_dir = bus_dir.join("devices");
    let Ok(entries) = fs::read_dir(&devices_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let dev_path = entry.path();
        if dev_path.join("driver").exists() {
            continue;
        }
        let uevent_path = dev_path.join("uevent");
        if uevent_path.is_file() {
            let _ = fs::write(&uevent_path, b"add\n");
        }
    }
}

/// Triggers coldplug uevents for unbound devices under `/sys/bus/*/devices/*`
/// (prioritizing storage/input buses), plus `/sys/class/block`, falling back to
/// walking `/sys/devices` when `bus/` is absent. Exits early if `stop` is set.
pub fn trigger_coldplug(sys_dir: &Path, stop: &AtomicBool) {
    let bus_root = sys_dir.join("bus");
    if bus_root.is_dir() {
        for &bname in PRIORITY_COLDPLUG_BUSES {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let bdir = bus_root.join(bname);
            if bdir.is_dir() {
                trigger_bus_devices(&bdir, stop);
            }
        }
        if let Ok(buses) = fs::read_dir(&bus_root) {
            for entry in buses.flatten() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let fname = entry.file_name();
                let Some(bname) = fname.to_str() else {
                    continue;
                };
                if PRIORITY_COLDPLUG_BUSES.contains(&bname) || SKIP_COLDPLUG_BUSES.contains(&bname)
                {
                    continue;
                }
                trigger_bus_devices(&entry.path(), stop);
            }
        }
        if let Ok(blocks) = fs::read_dir(sys_dir.join("class/block")) {
            for entry in blocks.flatten() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let uevent_path = entry.path().join("uevent");
                if uevent_path.is_file() {
                    let _ = fs::write(&uevent_path, b"add\n");
                }
            }
        }
        return;
    }

    let devices_dir = sys_dir.join("devices");
    let root = if devices_dir.exists() {
        devices_dir
    } else {
        sys_dir.to_path_buf()
    };

    let mut stack = vec![root];
    let mut is_root = true;
    while let Some(dir) = stack.pop() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            is_root = false;
            continue;
        };
        let mut pci_dirs = Vec::new();
        for entry in entries.flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if is_root
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("pci"))
                {
                    pci_dirs.push(path);
                } else {
                    stack.push(path);
                }
            } else if ft.is_file() && entry.file_name() == "uevent" {
                let _ = fs::write(&path, b"add\n");
            }
        }
        if is_root {
            stack.extend(pci_dirs);
            is_root = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_uevent_packet() {
        let pkt = b"add@/devices/pci0000:00/0000:00:04.0/virtio1/block/vda/vda1\0ACTION=add\0DEVPATH=/devices/pci0000:00/0000:00:04.0/virtio1/block/vda/vda1\0SUBSYSTEM=block\0MAJOR=254\0MINOR=1\0DEVNAME=vda1\0DEVTYPE=partition\0PARTN=1\0PARTNAME=rootfs\0";
        let ev = parse_uevent(pkt);
        assert_eq!(ev.action, "add");
        assert_eq!(ev.subsystem, "block");
        assert_eq!(ev.devname.as_deref(), Some("vda1"));
        assert_eq!(ev.devtype.as_deref(), Some("partition"));
        assert_eq!(ev.major, Some(254));
        assert_eq!(ev.minor, Some(1));
        assert_eq!(ev.partn, Some(1));
        assert_eq!(ev.partname.as_deref(), Some("rootfs"));
    }

    #[test]
    fn parses_modalias_uevent() {
        let pkt = b"add@/devices/pci0000:00/0000:00:01.0\0ACTION=add\0SUBSYSTEM=pci\0MODALIAS=pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00\0";
        let ev = parse_uevent(pkt);
        assert_eq!(ev.subsystem, "pci");
        assert_eq!(
            ev.modalias.as_deref(),
            Some("pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00")
        );
    }

    #[test]
    fn coldplug_triggers_unbound_bus_devices_and_skips_bound_and_virtual_buses() {
        let dir =
            std::env::temp_dir().join(format!("rooster_coldplug_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let unbound = dir.join("bus/pci/devices/0000:00:01.0");
        let bound = dir.join("bus/pci/devices/0000:00:02.0");
        let virt = dir.join("bus/cpu/devices/cpu0");
        fs::create_dir_all(&unbound).unwrap();
        fs::create_dir_all(bound.join("driver")).unwrap();
        fs::create_dir_all(&virt).unwrap();

        fs::write(unbound.join("uevent"), "").unwrap();
        fs::write(bound.join("uevent"), "").unwrap();
        fs::write(virt.join("uevent"), "").unwrap();

        let stop = AtomicBool::new(false);
        trigger_coldplug(&dir, &stop);

        assert_eq!(fs::read_to_string(unbound.join("uevent")).unwrap(), "add\n");
        assert_eq!(fs::read_to_string(bound.join("uevent")).unwrap(), "");
        assert_eq!(fs::read_to_string(virt.join("uevent")).unwrap(), "");

        let _ = fs::remove_dir_all(&dir);
    }
}
