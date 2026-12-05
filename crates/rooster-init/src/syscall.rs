use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::ptr;

const RAMFS_MAGIC: i64 = 0x858458f6u32 as i64;
const TMPFS_MAGIC: i64 = 0x01021994u32 as i64;

fn to_cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL byte"))
}

pub fn mount(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_src = source.map(to_cstring).transpose()?;
    let c_target = to_cstring(target)?;
    let c_fstype = fstype.map(to_cstring).transpose()?;
    let c_data = data.map(to_cstring).transpose()?;

    let rc = unsafe {
        libc::mount(
            c_src.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            c_target.as_ptr(),
            c_fstype.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            flags,
            c_data
                .as_ref()
                .map_or(ptr::null(), |s| s.as_ptr() as *const libc::c_void),
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn umount2(target: &str, flags: libc::c_int) -> io::Result<()> {
    let c_target = to_cstring(target)?;
    let rc = unsafe { libc::umount2(c_target.as_ptr(), flags) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn finit_module(fd: RawFd, params: &str, flags: libc::c_int) -> io::Result<()> {
    let c_params = to_cstring(params)?;
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, fd, c_params.as_ptr(), flags) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn chdir(path: &str) -> io::Result<()> {
    let c_path = to_cstring(path)?;
    let rc = unsafe { libc::chdir(c_path.as_ptr()) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn chroot(path: &str) -> io::Result<()> {
    let c_path = to_cstring(path)?;
    let rc = unsafe { libc::chroot(c_path.as_ptr()) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn execv(path: &str, args: &[String]) -> io::Error {
    let Ok(c_path) = to_cstring(path) else {
        return io::Error::new(io::ErrorKind::InvalidInput, "invalid exec path");
    };
    let mut c_args: Vec<CString> = Vec::with_capacity(args.len().max(1));
    if args.is_empty() {
        c_args.push(c_path.clone());
    } else {
        for arg in args {
            let Ok(ca) = to_cstring(arg) else {
                return io::Error::new(io::ErrorKind::InvalidInput, "invalid exec arg");
            };
            c_args.push(ca);
        }
    }
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(ptr::null());
    unsafe {
        libc::execv(c_path.as_ptr(), ptrs.as_ptr());
    }
    io::Error::last_os_error()
}

pub fn is_initramfs_root(path: &str) -> io::Result<bool> {
    let c_path = to_cstring(path)?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let f_type = stat.f_type as i64;
    Ok(f_type == RAMFS_MAGIC || f_type == TMPFS_MAGIC)
}

#[cfg(feature = "verity")]
pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;

#[cfg(feature = "verity")]
const KEYCTL_UNLINK: libc::c_long = 9;

#[cfg(feature = "verity")]
pub fn add_key(key_type: &str, description: &str, payload: &[u8], keyring: i32) -> io::Result<i32> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kernel key payload cannot be empty",
        ));
    }
    let c_type = to_cstring(key_type)?;
    let c_desc = to_cstring(description)?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            c_type.as_ptr(),
            c_desc.as_ptr(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
            keyring as libc::c_long,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as i32)
    }
}

#[cfg(feature = "verity")]
pub fn keyctl_unlink(key_id: i32, keyring: i32) -> io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_UNLINK,
            key_id as libc::c_long,
            keyring as libc::c_long,
            0 as libc::c_long,
            0 as libc::c_long,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
