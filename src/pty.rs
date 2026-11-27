//! A pty for the action, so a TUI runs the way it would under ssh.
//!
//! The slave keeps the kernel's default termios (cooked), exactly like sshd
//! gives a fresh pty: programs that want raw mode ask for it themselves, and a
//! plain `read` still gets line editing and echo. The client, meanwhile, puts
//! *its* terminal into raw mode so keystrokes travel as bytes instead of
//! arriving as signals.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub struct Pty {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

pub fn open(cols: u16, rows: u16) -> io::Result<Pty> {
    unsafe {
        let master_fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if master_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = OwnedFd::from_raw_fd(master_fd);
        if libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 {
            return Err(io::Error::last_os_error());
        }
        let name = slave_name(master_fd)?;
        let slave_fd = libc::open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if slave_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = OwnedFd::from_raw_fd(slave_fd);
        set_size(master_fd, cols, rows);
        Ok(Pty { master, slave })
    }
}

/// The slave's path. `ptsname_r` is a GNU/BSD extension that macOS lacks, so
/// there we fall back to `ptsname`, whose buffer Darwin keeps per-thread.
#[cfg(not(target_vendor = "apple"))]
fn slave_name(master_fd: RawFd) -> io::Result<std::ffi::CString> {
    let mut name = [0 as libc::c_char; 128];
    if unsafe { libc::ptsname_r(master_fd, name.as_mut_ptr(), name.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { Ok(std::ffi::CStr::from_ptr(name.as_ptr()).to_owned()) }
}

#[cfg(target_vendor = "apple")]
fn slave_name(master_fd: RawFd) -> io::Result<std::ffi::CString> {
    let ptr = unsafe { libc::ptsname(master_fd) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_owned())
}

/// Resize the pty; the kernel turns this into SIGWINCH for the foreground group.
pub fn set_size(fd: RawFd, cols: u16, rows: u16) {
    if cols == 0 || rows == 0 {
        return;
    }
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
    }
}

/// `cfmakeraw`, keeping the caller's original so it can be put back.
pub struct RawMode {
    fd: RawFd,
    original: libc::termios,
}

impl RawMode {
    /// `None` when `fd` is not a terminal: nothing to switch, nothing to restore.
    pub fn enter(fd: RawFd) -> Option<Self> {
        unsafe {
            if libc::isatty(fd) != 1 {
                return None;
            }
            let mut original: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut original) != 0 {
                return None;
            }
            let mut raw = original;
            libc::cfmakeraw(&mut raw);
            // ISIG stays off: Ctrl-C must reach the pty as a byte, and let the
            // program on the far side decide (that is what ssh does too).
            // TCSANOW, not TCSAFLUSH: bytes typed before we got here (or piped
            // in) must survive the switch, and flushing would drop them.
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { fd, original })
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.original);
        }
    }
}

pub fn is_tty(fd: RawFd) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

pub fn size(fd: RawFd) -> Option<(u16, u16)> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        return Some((ws.ws_col, ws.ws_row));
    }
    // A pty handed to us by a wrapper (`script(1)`, some CI runners) can report
    // 0x0; the shell's own convention is COLUMNS/LINES.
    let cols = std::env::var("COLUMNS").ok()?.parse().ok()?;
    let rows = std::env::var("LINES").ok()?.parse().ok()?;
    Some((cols, rows))
}

/// A pty must have *some* size: programs like yazi refuse to start on 0x0.
pub const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// A pty read after the child is gone reports EIO on Linux; treat it as EOF.
pub fn is_eof(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EIO) | Some(libc::EBADF))
        || err.kind() == io::ErrorKind::UnexpectedEof
}

/// Arrange for the child to own the pty: a new session plus a controlling tty.
///
/// # Safety
/// Must run between fork and exec, so it only touches async-signal-safe calls.
pub unsafe fn claim_controlling_tty() -> io::Result<()> {
    if libc::setsid() < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
