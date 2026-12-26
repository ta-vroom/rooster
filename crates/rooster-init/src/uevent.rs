use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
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

fn signal_eventfd_coalesced(fd: &OwnedFd, pending: &AtomicBool) {
    if !pending.swap(true, Ordering::SeqCst) {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { libc::write(fd.as_raw_fd(), val.as_ptr().cast(), val.len()) };
    }
}

fn drain_eventfd(fd: &OwnedFd, pending: &AtomicBool) {
    pending.store(false, Ordering::SeqCst);
    let mut val = 0u64;
    let _ = unsafe { libc::read(fd.as_raw_fd(), (&mut val as *mut u64).cast(), 8) };
}

struct ListenerInner {
    nl_fd: OwnedFd,
    wakeup_fd: Arc<OwnedFd>,
    wakeup_pending: Arc<AtomicBool>,
    synthetic_rx: Mutex<mpsc::Receiver<Uevent>>,
}

pub struct UeventListener {
    inner: OnceLock<ListenerInner>,
    init_lock: Mutex<()>,
    stop_coldplug: Arc<AtomicBool>,
}

impl UeventListener {
    pub fn new_lazy() -> Self {
        Self {
            inner: OnceLock::new(),
            init_lock: Mutex::new(()),
            stop_coldplug: Arc::new(AtomicBool::new(false)),
        }
    }

    fn ensure_inner(&self, alias_prefixes: Option<HashSet<String>>) -> io::Result<&ListenerInner> {
        if let Some(inner) = self.inner.get() {
            return Ok(inner);
        }

        let _guard = self
            .init_lock
            .lock()
            .map_err(|_| io::Error::other("uevent listener mutex poisoned"))?;
        if let Some(inner) = self.inner.get() {
            return Ok(inner);
        }

        // Open and bind netlink socket before spawning coldplug so no events are missed.
        let nl_fd = open_netlink_socket()?;
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            return Err(io::Error::last_os_error());
        }
        let wakeup_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });
        let wakeup_pending = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<Uevent>();

        let inner = ListenerInner {
            nl_fd,
            wakeup_fd: Arc::clone(&wakeup_fd),
            wakeup_pending: Arc::clone(&wakeup_pending),
            synthetic_rx: Mutex::new(rx),
        };
        let _ = self.inner.set(inner);
        let inner_ref = self.inner.get().unwrap();

        let stop = Arc::clone(&self.stop_coldplug);
        thread::spawn(move || {
            trigger_coldplug_with_sender(
                Path::new("/sys"),
                &stop,
                Some((&tx, &wakeup_fd, &wakeup_pending)),
                alias_prefixes.as_ref(),
            );
        });

        Ok(inner_ref)
    }

    pub fn ensure_started_with_buses(
        &self,
        alias_prefixes: Option<HashSet<String>>,
    ) -> io::Result<libc::c_int> {
        Ok(self.ensure_inner(alias_prefixes)?.nl_fd.as_raw_fd())
    }

    pub fn stop(&self) {
        self.stop_coldplug.store(true, Ordering::Relaxed);
    }

    fn try_recv_synthetic(inner: &ListenerInner) -> Option<Uevent> {
        inner
            .synthetic_rx
            .lock()
            .ok()
            .and_then(|rx| rx.try_recv().ok())
    }

    pub fn poll_event(&self, timeout_ms: i32) -> io::Result<Option<Uevent>> {
        let inner = self.ensure_inner(None)?;
        if let Some(ev) = Self::try_recv_synthetic(inner) {
            return Ok(Some(ev));
        }

        let raw_fd = inner.nl_fd.as_raw_fd();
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

        drain_eventfd(&inner.wakeup_fd, &inner.wakeup_pending);
        if let Some(ev) = Self::try_recv_synthetic(inner) {
            return Ok(Some(ev));
        }

        let mut pfds = [
            libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: inner.wakeup_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_eventfd(&inner.wakeup_fd, &inner.wakeup_pending);
            if let Some(ev) = Self::try_recv_synthetic(inner) {
                return Ok(Some(ev));
            }
        }
        if (pfds[0].revents & libc::POLLIN) == 0 {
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

const BOOT_COLDPLUG_BUSES: &[&str] = &[
    "pci", "virtio", "nvme", "scsi", "usb", "hid", "acpi", "platform", "mmc", "i2c", "serio",
];

fn bus_matches_alias_prefixes(bus: &str, prefixes: &HashSet<String>) -> bool {
    if prefixes.contains(bus) {
        return true;
    }
    matches!(bus, "platform" | "i2c" | "spi")
        && ["of", "acpi", "platform", "i2c", "spi"]
            .iter()
            .any(|p| prefixes.contains(*p))
}

fn build_rel_cpath<'a>(
    dev_bytes: &[u8],
    suffix_with_nul: &[u8],
    buf: &'a mut [u8; 280],
) -> Option<&'a [u8]> {
    let total = dev_bytes.len() + 1 + suffix_with_nul.len();
    if total > buf.len() || dev_bytes.contains(&0) {
        return None;
    }
    buf[..dev_bytes.len()].copy_from_slice(dev_bytes);
    buf[dev_bytes.len()] = b'/';
    buf[dev_bytes.len() + 1..total].copy_from_slice(suffix_with_nul);
    Some(&buf[..total])
}

enum ModaliasRead {
    Found(String),
    MissingOrEmpty,
    Overflow,
}

fn read_modalias_openat(dir_fd: libc::c_int, rel_cpath: &[u8]) -> ModaliasRead {
    let mfd = unsafe {
        libc::openat(
            dir_fd,
            rel_cpath.as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if mfd < 0 {
        return ModaliasRead::MissingOrEmpty;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(mfd) };
    let mut buf = [0u8; 256];
    let mut total = 0usize;
    while total < buf.len() {
        let n = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buf[total..].as_mut_ptr().cast(),
                buf.len() - total,
            )
        };
        if n > 0 {
            total += n as usize;
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return ModaliasRead::MissingOrEmpty;
        }
    }
    if total == buf.len() {
        return ModaliasRead::Overflow;
    }
    let Some(text) = std::str::from_utf8(&buf[..total]).ok().map(str::trim) else {
        return ModaliasRead::MissingOrEmpty;
    };
    if text.is_empty() {
        ModaliasRead::MissingOrEmpty
    } else {
        ModaliasRead::Found(text.to_string())
    }
}

fn pci_coldplug_priority(modalias: &str) -> u8 {
    if modalias.contains("bc02") {
        0 // PCI network controllers first (unblocks early SSH/Clevis)
    } else if modalias.contains(":v00001AF4") || modalias.contains("bc01sc08") {
        1 // virtio & NVMe
    } else if modalias.contains("bc01sc01") {
        3 // legacy IDE/PATA probes (e.g. ata_piix) last
    } else {
        2
    }
}

fn trigger_bus_devices(
    bus_dir: &Path,
    bus_name: &str,
    stop: &AtomicBool,
    synthetic: Option<(&mpsc::Sender<Uevent>, &OwnedFd, &AtomicBool)>,
) {
    let devices_dir = bus_dir.join("devices");
    let Ok(entries) = fs::read_dir(&devices_dir) else {
        return;
    };
    let dir_file = File::open(&devices_dir).ok();
    let dir_fd = dir_file.as_ref().map(AsRawFd::as_raw_fd);
    let mut cpath_buf = [0u8; 280];
    let mut pci_modaliases = Vec::new();

    for entry in entries.flatten() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let fname = entry.file_name();
        let fname_bytes = fname.as_bytes();

        if let Some(dfd) = dir_fd
            && let Some(cpath) = build_rel_cpath(fname_bytes, b"driver\0", &mut cpath_buf)
        {
            if unsafe { libc::faccessat(dfd, cpath.as_ptr().cast(), libc::F_OK, 0) } == 0 {
                continue;
            }
        } else if entry.path().join("driver").exists() {
            continue;
        }

        if let Some((tx, wakeup_fd, wakeup_pending)) = synthetic {
            let modalias_opt = if let Some(dfd) = dir_fd
                && let Some(cpath) = build_rel_cpath(fname_bytes, b"modalias\0", &mut cpath_buf)
            {
                match read_modalias_openat(dfd, cpath) {
                    ModaliasRead::Found(m) => Some(m),
                    ModaliasRead::MissingOrEmpty => None,
                    ModaliasRead::Overflow => fs::read_to_string(entry.path().join("modalias"))
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                }
            } else {
                fs::read_to_string(entry.path().join("modalias"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };

            if let Some(modalias) = modalias_opt {
                if bus_name == "pci" {
                    pci_modaliases.push(modalias);
                    continue;
                }
                if tx
                    .send(Uevent {
                        action: "add".to_string(),
                        subsystem: bus_name.to_string(),
                        modalias: Some(modalias),
                        ..Default::default()
                    })
                    .is_ok()
                {
                    signal_eventfd_coalesced(wakeup_fd, wakeup_pending);
                    continue;
                }
            }
        }

        if let Some(dfd) = dir_fd
            && let Some(cpath) = build_rel_cpath(fname_bytes, b"uevent\0", &mut cpath_buf)
        {
            let ufd = unsafe {
                libc::openat(dfd, cpath.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC)
            };
            if ufd >= 0 {
                let fd = unsafe { OwnedFd::from_raw_fd(ufd) };
                let _ = unsafe { libc::write(fd.as_raw_fd(), b"add\n".as_ptr().cast(), 4) };
            }
        } else {
            let uevent_path = entry.path().join("uevent");
            if uevent_path.is_file() {
                let _ = fs::write(&uevent_path, b"add\n");
            }
        }
    }

    if let Some((tx, wakeup_fd, wakeup_pending)) = synthetic
        && !pci_modaliases.is_empty()
    {
        pci_modaliases.sort_by_key(|m| pci_coldplug_priority(m));
        for modalias in pci_modaliases {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if tx
                .send(Uevent {
                    action: "add".to_string(),
                    subsystem: bus_name.to_string(),
                    modalias: Some(modalias),
                    ..Default::default()
                })
                .is_ok()
            {
                signal_eventfd_coalesced(wakeup_fd, wakeup_pending);
            }
        }
    }
}

/// Triggers coldplug uevents for unbound boot-relevant bus devices
/// (`BOOT_COLDPLUG_BUSES`), falling back to walking `/sys/devices` when
/// `bus/` is absent. Exits early if `stop` is set.
#[cfg_attr(not(test), allow(dead_code))]
pub fn trigger_coldplug(sys_dir: &Path, stop: &AtomicBool) {
    trigger_coldplug_with_sender(sys_dir, stop, None, None);
}

fn trigger_coldplug_with_sender(
    sys_dir: &Path,
    stop: &AtomicBool,
    synthetic: Option<(&mpsc::Sender<Uevent>, &OwnedFd, &AtomicBool)>,
    alias_prefixes: Option<&HashSet<String>>,
) {
    let bus_root = sys_dir.join("bus");
    if bus_root.is_dir() {
        for &bname in BOOT_COLDPLUG_BUSES {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Some(prefixes) = alias_prefixes
                && !bus_matches_alias_prefixes(bname, prefixes)
            {
                continue;
            }
            let bdir = bus_root.join(bname);
            if bdir.is_dir() {
                trigger_bus_devices(&bdir, bname, stop, synthetic);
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
        let non_boot = dir.join("bus/thunderbolt/devices/0-0");
        fs::create_dir_all(&unbound).unwrap();
        fs::create_dir_all(bound.join("driver")).unwrap();
        fs::create_dir_all(&virt).unwrap();
        fs::create_dir_all(&non_boot).unwrap();

        fs::write(unbound.join("uevent"), "").unwrap();
        fs::write(bound.join("uevent"), "").unwrap();
        fs::write(virt.join("uevent"), "").unwrap();
        fs::write(non_boot.join("uevent"), "").unwrap();

        let stop = AtomicBool::new(false);
        let prefixes = HashSet::from(["acpi".to_string()]);
        assert!(bus_matches_alias_prefixes("platform", &prefixes));
        assert!(bus_matches_alias_prefixes("i2c", &prefixes));
        trigger_coldplug_with_sender(&dir, &stop, None, Some(&prefixes));
        assert_eq!(fs::read_to_string(unbound.join("uevent")).unwrap(), "");
        trigger_coldplug(&dir, &stop);

        assert_eq!(fs::read_to_string(unbound.join("uevent")).unwrap(), "add\n");
        assert_eq!(fs::read_to_string(bound.join("uevent")).unwrap(), "");
        assert_eq!(fs::read_to_string(virt.join("uevent")).unwrap(), "");
        assert_eq!(fs::read_to_string(non_boot.join("uevent")).unwrap(), "");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn coldplug_reads_modalias_directly_in_userspace_when_sender_provided() {
        let dir = std::env::temp_dir().join(format!(
            "rooster_coldplug_direct_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let with_modalias = dir.join("bus/pci/devices/0000:00:01.0");
        let without_modalias = dir.join("bus/pci/devices/0000:00:02.0");
        fs::create_dir_all(&with_modalias).unwrap();
        fs::create_dir_all(&without_modalias).unwrap();
        fs::write(with_modalias.join("modalias"), "pci:v00001AF4d00001001\n").unwrap();
        fs::write(with_modalias.join("uevent"), "").unwrap();
        fs::write(without_modalias.join("uevent"), "").unwrap();

        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(raw_efd >= 0);
        let wakeup_fd = unsafe { OwnedFd::from_raw_fd(raw_efd) };
        let (tx, rx) = mpsc::channel();
        let stop = AtomicBool::new(false);
        let wakeup_pending = AtomicBool::new(false);

        trigger_coldplug_with_sender(&dir, &stop, Some((&tx, &wakeup_fd, &wakeup_pending)), None);

        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.action, "add");
        assert_eq!(ev.subsystem, "pci");
        assert_eq!(ev.modalias.as_deref(), Some("pci:v00001AF4d00001001"));
        assert!(rx.try_recv().is_err());

        // Direct modalias path skipped writing to sysfs uevent; fallback path wrote "add\n".
        assert_eq!(
            fs::read_to_string(with_modalias.join("uevent")).unwrap(),
            ""
        );
        assert_eq!(
            fs::read_to_string(without_modalias.join("uevent")).unwrap(),
            "add\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pci_coldplug_priority_orders_network_before_storage_and_ide() {
        let net = "pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00";
        let nvme = "pci:v00001B36d00000010sv00001AF4sd00001100bc01sc08i02";
        let virtio_blk = "pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00";
        let other = "pci:v00001234d00001111sv00001AF4sd00001100bc03sc00i00";
        let ide = "pci:v00008086d00007010sv00001AF4sd00001100bc01sc01i80";

        assert_eq!(pci_coldplug_priority(net), 0);
        assert_eq!(pci_coldplug_priority(nvme), 1);
        assert_eq!(pci_coldplug_priority(virtio_blk), 1);
        assert_eq!(pci_coldplug_priority(other), 2);
        assert_eq!(pci_coldplug_priority(ide), 3);
    }
}
