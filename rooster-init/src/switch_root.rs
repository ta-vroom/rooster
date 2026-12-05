use crate::syscall;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn move_or_umount(src: &str, newroot: &str, sub: &str) {
    let target = format!("{newroot}/{sub}");
    if Path::new(&target).is_dir()
        && syscall::mount(
            Some(src),
            &target,
            None,
            libc::MS_MOVE as libc::c_ulong,
            None,
        )
        .is_ok()
    {
        return;
    }
    let _ = syscall::umount2(src, libc::MNT_DETACH);
}

fn delete_recursive_same_dev(dir: &Path, root_dev: u64, skip_dir: &Path) -> io::Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == skip_dir {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != root_dev {
            continue;
        }
        if meta.is_dir() {
            let _ = delete_recursive_same_dev(&path, root_dev, skip_dir);
            let _ = fs::remove_dir(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

pub fn switch_root(newroot: &str, init_path: &str, args: &[String]) -> io::Result<()> {
    if !syscall::is_initramfs_root("/")? {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "refusing switch_root: '/' is not ramfs or tmpfs",
        ));
    }

    for dir in ["dev", "proc", "sys", "run"] {
        let src = format!("/{dir}");
        if Path::new(&src).exists() {
            move_or_umount(&src, newroot, dir);
        }
    }

    let root_meta = fs::symlink_metadata("/")?;
    let _ = delete_recursive_same_dev(Path::new("/"), root_meta.dev(), Path::new(newroot));

    syscall::chdir(newroot)?;
    syscall::mount(Some("."), "/", None, libc::MS_MOVE as libc::c_ulong, None)?;
    syscall::chroot(".")?;
    syscall::chdir("/")?;

    let err = syscall::execv(init_path, args);
    Err(io::Error::new(
        err.kind(),
        format!("execv({init_path}): {err}"),
    ))
}
