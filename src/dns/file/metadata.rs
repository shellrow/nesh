#[cfg(not(target_os = "openbsd"))]
use std::os::fd::RawFd;
use std::{fs::File, io, os::fd::AsRawFd};

fn unsupported() -> io::Error {
    io::Error::from_raw_os_error(libc::EOPNOTSUPP)
}
#[cfg(target_os = "linux")]
pub(super) fn preserve(src: &File, dst: Option<&File>) -> io::Result<()> {
    use std::ffi::CStr;
    let fd = src.as_raw_fd();
    let mut flags: libc::c_long = 0;
    if unsafe { libc::ioctl(fd, libc::FS_IOC_GETFLAGS, &mut flags) } == 0 {
        const IMMUTABLE_OR_APPEND: libc::c_long = 0x10 | 0x20; // FS_IMMUTABLE_FL | FS_APPEND_FL
        if flags & IMMUTABLE_OR_APPEND != 0 {
            return Err(unsupported());
        }
        if let Some(dst) = dst {
            let mut other: libc::c_long = 0;
            if unsafe { libc::ioctl(dst.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut other) } < 0
                || other != flags
            {
                return Err(unsupported());
            }
        }
    } else {
        let e = io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::ENOTTY | libc::EOPNOTSUPP)) {
            return Err(e);
        }
    }
    fn length(n: isize) -> io::Result<usize> {
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n > 65536 {
            Err(io::Error::from_raw_os_error(libc::EOVERFLOW))
        } else {
            Ok(n as usize)
        }
    }
    let list_size = |fd: RawFd| length(unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) });
    let n = list_size(fd)?;
    let Some(dst) = dst.map(AsRawFd::as_raw_fd) else {
        return Ok(());
    };
    let changed = || io::Error::from_raw_os_error(libc::EAGAIN);
    let mut list = vec![0u8; n];
    if length(unsafe { libc::flistxattr(fd, list.as_mut_ptr().cast(), n) })? != n {
        return Err(changed());
    }
    let mut names = &list[..];
    while !names.is_empty() {
        let name = CStr::from_bytes_until_nul(names)
            .map_err(|_| io::Error::from_raw_os_error(libc::EPROTO))?;
        names = &names[name.to_bytes_with_nul().len()..];
        let size = length(unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) })?;
        let mut bytes = vec![0u8; size];
        if length(unsafe { libc::fgetxattr(fd, name.as_ptr(), bytes.as_mut_ptr().cast(), size) })?
            != size
        {
            return Err(changed());
        }
        if unsafe { libc::fsetxattr(dst, name.as_ptr(), bytes.as_ptr().cast(), size, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if list_size(dst)? != n {
        return Err(unsupported());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(super) fn preserve(src: &File, _dst: Option<&File>) -> io::Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(src.as_raw_fd(), &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if st.st_flags != 0 {
        return Err(unsupported());
    }
    #[cfg(any(target_os = "netbsd", target_os = "freebsd"))]
    {
        use crate::platform::abi::*;
        unsafe extern "C" {
            fn acl_get_fd_np(fd: RawFd, kind: i32) -> *mut libc::c_void;
            fn acl_is_trivial_np(acl: *mut libc::c_void, trivial: *mut i32) -> i32;
            fn acl_free(acl: *mut libc::c_void) -> i32;
        }
        for (cap, ty) in [
            (_PC_ACL_EXTENDED, ACL_TYPE_ACCESS),
            (_PC_ACL_NFS4, ACL_TYPE_NFS4),
        ] {
            // -1 with errno unchanged means an indeterminate pathconf limit.
            #[cfg(target_os = "netbsd")]
            let ep = unsafe { libc::__errno() };
            #[cfg(target_os = "freebsd")]
            let ep = unsafe { libc::__error() };
            unsafe {
                *ep = 0;
            }
            let enabled = unsafe { libc::fpathconf(src.as_raw_fd(), cap as i32) };
            if enabled < 0 && !matches!(unsafe { *ep }, 0 | libc::EINVAL | libc::EOPNOTSUPP) {
                return Err(io::Error::last_os_error());
            }
            if enabled <= 0 {
                continue;
            }
            for file in std::iter::once(src).chain(_dst) {
                let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ty as i32) };
                if acl.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let mut trivial = 0;
                let rc = unsafe { acl_is_trivial_np(acl, &mut trivial) };
                let err = (rc != 0).then(io::Error::last_os_error);
                unsafe {
                    acl_free(acl);
                }
                if let Some(e) = err {
                    return Err(e);
                }
                if trivial == 0 {
                    return Err(unsupported());
                }
            }
        }
        for ns in [EXTATTR_NAMESPACE_USER, EXTATTR_NAMESPACE_SYSTEM] {
            let n = unsafe {
                libc::extattr_list_fd(src.as_raw_fd(), ns as i32, std::ptr::null_mut(), 0)
            };
            if n < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EOPNOTSUPP) {
                return Err(io::Error::last_os_error());
            }
            if n > 0 {
                return Err(unsupported());
            }
        }
    }
    Ok(())
}
