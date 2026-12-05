use crate::syscall;
use std::fs;
use std::io;
use std::path::Path;

fn ensure_dir(path: &str) -> io::Result<()> {
    if !Path::new(path).exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

fn mount_tolerant(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    ensure_dir(target)?;
    match syscall::mount(source, target, fstype, flags, data) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("mount {target} ({}): {e}", fstype.unwrap_or("none")),
        )),
    }
}

pub fn mount_virtual_filesystems() -> io::Result<()> {
    let common_flags = (libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV) as libc::c_ulong;

    mount_tolerant(Some("proc"), "/proc", Some("proc"), common_flags, None)?;
    mount_tolerant(Some("sysfs"), "/sys", Some("sysfs"), common_flags, None)?;
    mount_tolerant(
        Some("devtmpfs"),
        "/dev",
        Some("devtmpfs"),
        libc::MS_NOSUID as libc::c_ulong,
        Some("mode=0755"),
    )?;
    mount_tolerant(
        Some("devpts"),
        "/dev/pts",
        Some("devpts"),
        (libc::MS_NOSUID | libc::MS_NOEXEC) as libc::c_ulong,
        Some("gid=5,mode=0620"),
    )?;
    mount_tolerant(
        Some("tmpfs"),
        "/run",
        Some("tmpfs"),
        (libc::MS_NOSUID | libc::MS_NODEV) as libc::c_ulong,
        Some("mode=0755"),
    )?;
    ensure_dir("/newroot")?;
    Ok(())
}
