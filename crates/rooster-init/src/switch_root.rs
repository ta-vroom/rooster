use crate::syscall;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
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

fn delete_dir_contents_fd(dirfd: libc::c_int, root_dev: u64, skip_name: Option<&[u8]>) {
    let dir = unsafe { libc::fdopendir(dirfd) };
    if dir.is_null() {
        unsafe {
            libc::close(dirfd);
        }
        return;
    }
    let raw_dirfd = unsafe { libc::dirfd(dir) };

    loop {
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        let name_ptr = unsafe { (*ent).d_name.as_ptr() };
        let name_bytes = unsafe { CStr::from_ptr(name_ptr) }.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if skip_name.is_some_and(|s| s == name_bytes) {
            continue;
        }

        let d_type = unsafe { (*ent).d_type };
        if d_type != libc::DT_DIR && d_type != libc::DT_UNKNOWN {
            unsafe {
                libc::unlinkat(raw_dirfd, name_ptr, 0);
            }
            continue;
        }

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(raw_dirfd, name_ptr, &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 || (st.st_dev as u64) != root_dev {
            continue;
        }

        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let child_fd = unsafe {
                libc::openat(
                    raw_dirfd,
                    name_ptr,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd >= 0 {
                delete_dir_contents_fd(child_fd, root_dev, None);
                unsafe {
                    libc::unlinkat(raw_dirfd, name_ptr, libc::AT_REMOVEDIR);
                }
            }
        } else {
            unsafe {
                libc::unlinkat(raw_dirfd, name_ptr, 0);
            }
        }
    }

    unsafe {
        libc::closedir(dir);
    }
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
    let skip_name = Path::new(newroot).file_name().map(|n| n.as_bytes());
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd >= 0 {
        delete_dir_contents_fd(root_fd, root_meta.dev(), skip_name);
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::symlink;

    #[test]
    fn deletes_nested_entries_while_preserving_skip_name() {
        let base = std::env::temp_dir().join(format!("rooster_switch_root_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub/nested")).unwrap();
        fs::create_dir_all(base.join("newroot/etc")).unwrap();
        fs::write(base.join("top.txt"), b"hello").unwrap();
        fs::write(base.join("sub/nested/deep.ko"), b"mod").unwrap();
        fs::write(base.join("newroot/etc/keep"), b"stay").unwrap();
        symlink("top.txt", base.join("link")).unwrap();

        let meta = fs::symlink_metadata(&base).unwrap();
        let c_base = CString::new(base.as_os_str().as_bytes()).unwrap();
        let dirfd = unsafe {
            libc::open(
                c_base.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(dirfd >= 0);

        delete_dir_contents_fd(dirfd, meta.dev(), Some(b"newroot"));

        assert!(!base.join("top.txt").exists());
        assert!(!base.join("link").exists());
        assert!(!base.join("sub").exists());
        assert!(base.join("newroot/etc/keep").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
