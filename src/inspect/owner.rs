// A PID may be reused between an endpoint dump and the provider's name lookup.
// Only publish a joined name after checking that the process predates the dump.
use std::collections::HashMap;

pub(super) struct OwnerSnapshot {
    before: Option<u64>,
    stable: HashMap<u32, bool>,
}

impl OwnerSnapshot {
    pub(super) fn begin() -> Self {
        Self {
            before: boundary(),
            stable: HashMap::new(),
        }
    }

    pub(super) fn name<'a>(&mut self, pid: u32, name: &'a str) -> Option<&'a str> {
        if name.is_empty() || pid == 0 {
            return None;
        }
        let before = self.before?;
        let stable = self
            .stable
            .entry(pid)
            .or_insert_with(|| started(pid).is_some_and(|start| start > 0 && start < before));
        stable.then_some(name)
    }
}

#[cfg(target_os = "linux")]
fn boundary() -> Option<u64> {
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * hz + ts.tv_nsec as u64 * hz / 1_000_000_000)
}

#[cfg(target_os = "linux")]
fn started(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // comm may contain a closing parenthesis, a newline or non-UTF-8 bytes.
    let end = stat.iter().rposition(|&b| b == b')')?;
    let fields = std::str::from_utf8(&stat[end + 1..]).ok()?;
    fields.split_ascii_whitespace().nth(19)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn boundary() -> Option<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    u64::try_from(now.as_micros()).ok()
}

#[cfg(target_os = "macos")]
fn started(pid: u32) -> Option<u64> {
    let mut row: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of_val(&row) as i32;
    let n = unsafe {
        libc::proc_pidinfo(
            pid.try_into().ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut row).cast(),
            size,
        )
    };
    (n == size && row.pbi_pid == pid)
        .then(|| row.pbi_start_tvsec * 1_000_000 + row.pbi_start_tvusec)
}
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn started(pid: u32) -> Option<u64> {
    use crate::platform::abi::*;
    #[cfg(target_os = "freebsd")]
    let (mut mib, id, sec, us) = (
        [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid.try_into().ok()?,
        ],
        PROC_KI_PID,
        PROC_TV_SEC,
        PROC_TV_USEC,
    );
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    let (mut mib, id, sec, us) = (
        [
            libc::CTL_KERN,
            #[cfg(target_os = "netbsd")]
            libc::KERN_PROC2,
            #[cfg(target_os = "openbsd")]
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid.try_into().ok()?,
            PROC_SIZE as i32,
            1,
        ],
        PROC_P_PID,
        PROC_P_USTART_SEC,
        PROC_P_USTART_USEC,
    );
    let mut size = PROC_SIZE;
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as _,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && size == PROC_SIZE && id.read(&buf) == u64::from(pid))
        .then(|| sec.read(&buf) * 1_000_000 + us.read(&buf))
}
#[cfg(windows)]
fn started(pid: u32) -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut start = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(process, &mut start, &mut exit, &mut kernel, &mut user);
        CloseHandle(process);
        if ok == 0 {
            return None;
        }
        let ticks = (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime);
        (ticks / 10).checked_sub(11_644_473_600_000_000)
    }
}
