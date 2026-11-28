//! Who is on the other end of the socket?
//!
//! Under `ssh -R`, every connection that reaches us is opened by the local ssh
//! *client* process that owns the tunnel. `SO_PEERCRED` gives us its pid, its
//! argv gives us the destination, `-F`/`-S`/`-p`/`-J`, and `ssh -G` turns that
//! into the host/port/user the actions need. Nothing has to be configured or
//! agreed with the remote side — the connection *is* the identity.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

/// Options of `ssh` that consume the following argv element.
const OPTS_WITH_ARG: &[char] = &[
    'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'p', 'Q', 'R', 'S', 'W',
    'w',
];

#[derive(Debug, Default, Clone)]
pub struct SshArgs {
    /// The destination as typed: an alias, a hostname, or an IP.
    pub target: Option<String>,
    pub config: Option<String>,
    pub control_path: Option<String>,
    pub port: Option<u16>,
    pub jump: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Resolved {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub proxy_jump: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Identity {
    pub peer_pid: Option<i32>,
    pub peer_exe: Option<String>,
    pub ssh: Option<SshArgs>,
    pub resolved: Option<Resolved>,
    /// The peer's raw argv, for the audit trail and for diagnosing a missing target.
    pub peer_argv: Option<Vec<String>>,
    /// Why the identity is empty or partial. Surfaced by `baton list`/`doctor`
    /// and the server log: a silent empty identity costs hours to debug.
    pub note: Option<String>,
}

impl Identity {
    /// Best-effort: every step degrades to `None` instead of failing the call.
    pub async fn for_peer(stream: &tokio::net::UnixStream, hint: Option<&str>) -> Self {
        let mut id = Identity::default();
        let pid = match peer_pid(stream) {
            Ok(pid) => pid,
            Err(e) => {
                id.note = Some(format!("peer credentials unavailable: {e}"));
                return id;
            }
        };
        id.peer_pid = Some(pid);
        id.peer_exe = exe_name(pid);
        let Some(argv) = cmdline(pid) else {
            return with_hint(id, hint).await;
        };
        // Only an ssh client tells us which machine we are talking to; anything
        // else (a local `baton run`, a test harness) simply has no identity.
        if !looks_like_ssh(id.peer_exe.as_deref(), argv.first().map(String::as_str)) {
            id.note = Some(format!(
                "peer pid {pid} is {:?} (argv0 {:?}), not an ssh client",
                id.peer_exe,
                argv.first()
            ));
            return id;
        }
        let mut ssh = parse_ssh_argv(&argv);
        id.peer_argv = Some(argv.clone());
        // A master's title still carries its control path: `ssh: <ctl> [mux]`.
        // Recovering it lets actions reuse the authenticated connection (rsync -e).
        if ssh.control_path.is_none() {
            if let Some(ctl) = control_path_from_title(&argv[0]) {
                ssh.control_path = Some(ctl);
            }
        }
        if ssh.target.is_none() {
            // A ControlMaster rewrites its own argv into `ssh: <ctl> [mux]`
            // (setproctitle), so the destination is gone from /proc. Fall back
            // to the name encoded in the tunnel socket path.
            ssh.target = hint.map(str::to_string);
            if ssh.target.is_some() {
                id.note = Some(format!(
                    "peer is an ssh master with a rewritten argv ({:?}); target taken from the tunnel name",
                    argv.first()
                ));
            } else {
                id.note = Some(format!("no destination in the peer argv: {argv:?}"));
            }
        }
        if ssh.target.is_some() {
            id.resolved = resolve(&ssh).await;
            if id.resolved.is_none() && id.note.is_none() {
                id.note = Some(format!(
                    "ssh -G failed for target {:?}; host/port stay empty",
                    ssh.target
                ));
            }
        }
        id.ssh = Some(ssh);
        id
    }

    /// Env handed to the action, so a script can drive `rsync`/`scp` itself
    /// over the very connection the user already authenticated.
    pub fn env(&self) -> Vec<(String, String)> {
        fn put(out: &mut Vec<(String, String)>, key: &str, value: Option<&String>) {
            if let Some(value) = value {
                out.push((key.to_string(), value.clone()));
            }
        }
        fn put_num(out: &mut Vec<(String, String)>, key: &str, value: Option<u16>) {
            if let Some(value) = value {
                out.push((key.to_string(), value.to_string()));
            }
        }
        let mut out = Vec::new();
        let Some(ssh) = &self.ssh else { return out };
        put(&mut out, "BATON_TARGET", ssh.target.as_ref());
        put(&mut out, "BATON_SSH_CFG", ssh.config.as_ref());
        put(&mut out, "BATON_SSH_CTL", ssh.control_path.as_ref());
        put(&mut out, "BATON_SSH_JUMP", ssh.jump.as_ref());
        put_num(&mut out, "BATON_SSH_PORT", ssh.port);
        if let Some(resolved) = &self.resolved {
            put(&mut out, "BATON_HOST", resolved.host.as_ref());
            put(&mut out, "BATON_USER", resolved.user.as_ref());
            put(&mut out, "BATON_PROXY_JUMP", resolved.proxy_jump.as_ref());
            put_num(&mut out, "BATON_PORT", resolved.port);
        }
        if let Some(pid) = self.peer_pid {
            out.push(("BATON_PEER_PID".into(), pid.to_string()));
        }
        out
    }
}

/// `ssh: /path/to/ctl [mux]` → `/path/to/ctl`. OpenSSH rewrites its title with
/// setproctitle once the master is up; the format is the only place the control
/// path survives, so the match is deliberately strict.
pub fn control_path_from_title(argv0: &str) -> Option<String> {
    let rest = argv0.strip_prefix("ssh: ")?;
    let rest = rest.strip_suffix(" [mux]")?.trim();
    (!rest.is_empty()).then(|| rest.to_string())
}

/// Keep whatever we learned and attach the hint when there is no argv at all.
async fn with_hint(mut id: Identity, hint: Option<&str>) -> Identity {
    let Some(target) = hint else {
        id.note = Some("no argv and no tunnel name".into());
        return id;
    };
    let ssh = SshArgs {
        target: Some(target.to_string()),
        ..Default::default()
    };
    id.resolved = resolve(&ssh).await;
    id.note = Some("target taken from the tunnel name (no readable argv)".into());
    id.ssh = Some(ssh);
    id
}

/// Parse the ssh client's argv. Tolerant by design: an option we mis-handle
/// costs a wrong `target`, never a wrong action.
pub fn parse_ssh_argv(argv: &[String]) -> SshArgs {
    let scan = scan_ssh_argv(argv);
    SshArgs {
        target: scan.destination.map(|i| argv[i].clone()),
        config: scan.config,
        control_path: scan.control_path,
        port: scan.port,
        jump: scan.jump,
    }
}

/// Where the destination sits in an ssh argv, using ssh's own rule: the first
/// non-option argument, or the one after `--`.
///
/// `baton ssh` needs the index, not just the value: ssh stops parsing options at
/// the destination, so a flag appended after it would be read as a remote
/// command instead.
pub fn destination_index(argv: &[String]) -> Option<usize> {
    scan_ssh_argv(argv).destination
}

#[derive(Default)]
struct Scan {
    destination: Option<usize>,
    config: Option<String>,
    control_path: Option<String>,
    port: Option<u16>,
    jump: Option<String>,
}

fn scan_ssh_argv(argv: &[String]) -> Scan {
    let mut out = Scan::default();
    let mut i = 1; // skip argv[0]
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if arg == "--" {
            // Everything after `--` is positional. A rewritten title keeps
            // argc but fills the slots with empty strings (macOS), so skip them.
            while i < argv.len() && argv[i].is_empty() {
                i += 1;
            }
            if i < argv.len() {
                out.destination = Some(i);
            }
            break;
        }
        if let Some(body) = arg.strip_prefix("--") {
            // Long option: `--option=value` or a bare flag. Neither is a destination.
            let _ = body;
            continue;
        }
        if let Some(body) = arg.strip_prefix('-') {
            if body.is_empty() {
                continue;
            }
            // A cluster like `-vvv` or `-4C`; the first letter taking an
            // argument swallows the rest of the cluster.
            for (n, c) in body.char_indices() {
                if !OPTS_WITH_ARG.contains(&c) {
                    continue;
                }
                let inline = &body[n + c.len_utf8()..];
                let value = if !inline.is_empty() {
                    inline.to_string()
                } else if let Some(next) = argv.get(i) {
                    i += 1;
                    next.clone()
                } else {
                    String::new()
                };
                match c {
                    'F' => out.config = Some(value),
                    'S' => out.control_path = Some(value),
                    'p' => out.port = value.parse().ok(),
                    'J' => out.jump = Some(value),
                    _ => {}
                }
                break;
            }
            continue;
        }
        // First positional argument is the destination. A rewritten title
        // (setproctitle) leaves the rest of argc filled with empty strings, and
        // an empty destination would resolve to nonsense via `ssh -G`.
        if arg.is_empty() {
            continue;
        }
        out.destination = Some(i - 1);
        break;
    }
    out
}

/// `ssh -G` turns the typed destination plus `-F`/`-p` into the effective
/// host, port and user. Best-effort, bounded, and never fatal.
pub async fn resolve(ssh: &SshArgs) -> Option<Resolved> {
    let target = ssh.target.as_ref()?;
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.arg("-G");
    if let Some(cfg) = &ssh.config {
        cmd.arg("-F").arg(cfg);
    }
    if let Some(port) = ssh.port {
        cmd.arg("-p").arg(port.to_string());
    }
    cmd.arg(target).stdin(Stdio::null()).stderr(Stdio::null());
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut r = Resolved::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        match key {
            "hostname" => r.host = Some(value.to_string()),
            "port" => r.port = value.parse().ok(),
            "user" => r.user = Some(value.to_string()),
            "proxyjump" if value != "none" => r.proxy_jump = Some(value.to_string()),
            _ => {}
        }
    }
    Some(r)
}

/// The pid of the process on the other end of a unix socket.
pub fn peer_pid(stream: &tokio::net::UnixStream) -> std::io::Result<i32> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(cred.pid)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                &mut pid as *mut libc::pid_t as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "peer credentials are not implemented on this platform",
        ))
    }
}

#[cfg(target_os = "linux")]
fn cmdline(pid: i32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    (!args.is_empty()).then_some(args)
}

#[cfg(target_os = "macos")]
fn cmdline(pid: i32) -> Option<Vec<String>> {
    // KERN_PROCARGS2 lays out: argc (i32), exec_path, NUL padding, argv[0..argc].
    // Same-uid processes are readable; anything else is not, and we degrade.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < 5 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    if argc <= 0 || argc > 4096 {
        return None;
    }
    let mut rest = &buf[4..];
    let end = rest.iter().position(|b| *b == 0)?; // exec path
    rest = &rest[end + 1..];
    while rest.first() == Some(&0) {
        rest = &rest[1..];
    }
    let mut out = Vec::new();
    for _ in 0..argc {
        let end = rest.iter().position(|b| *b == 0)?;
        out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        rest = &rest[end + 1..];
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(target_os = "linux")]
fn exe_name(pid: i32) -> Option<String> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    path.file_name().map(|n| n.to_string_lossy().into_owned())
}

#[cfg(target_os = "macos")]
fn exe_name(_pid: i32) -> Option<String> {
    None
}

/// Whether the peer looks like an ssh client: its executable, the name it was
/// invoked as (`exec -a`, wrappers, busybox), or a ControlMaster's rewritten
/// title. A false negative only loses the identity, never a call.
pub fn looks_like_ssh(exe: Option<&str>, argv0: Option<&str>) -> bool {
    fn is_ssh(name: &str) -> bool {
        let base = Path::new(name)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        matches!(base.as_str(), "ssh" | "ssh.exe") || base.starts_with("ssh-")
    }
    // macOS has no /proc, so the executable name is unknown and `argv0` is all
    // we get - and once the master is up that is `ssh: <ctl> [mux]`, whose
    // basename is the control path, not `ssh`.
    exe.is_some_and(is_ssh)
        || argv0.is_some_and(|a| is_ssh(a) || control_path_from_title(a).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn plain_alias_is_the_destination() {
        let a = parse_ssh_argv(&argv("ssh dev"));
        assert_eq!(a.target.as_deref(), Some("dev"));
        assert_eq!(a.config, None);
    }

    #[test]
    fn options_before_the_destination_are_read() {
        let a = parse_ssh_argv(&argv("ssh -F /tmp/cfg -S /tmp/ctl -p 2222 dev"));
        assert_eq!(a.target.as_deref(), Some("dev"));
        assert_eq!(a.config.as_deref(), Some("/tmp/cfg"));
        assert_eq!(a.control_path.as_deref(), Some("/tmp/ctl"));
        assert_eq!(a.port, Some(2222));
    }

    #[test]
    fn inline_values_clusters_and_the_double_dash_form() {
        let a = parse_ssh_argv(&argv("ssh -4C -p2222 -oFoo=bar -- 1.2.3.4 tar cf - ."));
        assert_eq!(a.target.as_deref(), Some("1.2.3.4"));
        assert_eq!(a.port, Some(2222));

        let b = parse_ssh_argv(&argv("ssh -vvv -J jump 10.0.0.5"));
        assert_eq!(b.target.as_deref(), Some("10.0.0.5"));
        assert_eq!(b.jump.as_deref(), Some("jump"));
    }

    #[test]
    fn a_command_after_the_destination_is_not_mistaken_for_it() {
        let a = parse_ssh_argv(&argv("ssh dev -t something"));
        assert_eq!(a.target.as_deref(), Some("dev"));
    }

    #[test]
    fn a_master_title_yields_its_control_path() {
        assert_eq!(
            control_path_from_title("ssh: /home/me/.ssh/master-me@host:22 [mux]").as_deref(),
            Some("/home/me/.ssh/master-me@host:22")
        );
        assert_eq!(control_path_from_title("ssh"), None);
        assert_eq!(
            control_path_from_title("ssh: /tmp/ctl"),
            None,
            "no [mux] marker"
        );
        assert_eq!(control_path_from_title("baton"), None);
    }

    #[test]
    fn a_master_title_still_counts_as_an_ssh_peer() {
        // macOS: no /proc/<pid>/exe, and the title is the only argv we get.
        assert!(looks_like_ssh(
            None,
            Some("ssh: /Users/me/.ssh/master-me@host:22 [mux]")
        ));
        assert!(looks_like_ssh(None, Some("ssh")));
        assert!(looks_like_ssh(Some("ssh"), Some("/usr/bin/ssh")));
        assert!(!looks_like_ssh(None, Some("baton")));
        assert!(!looks_like_ssh(None, Some("ssh: /tmp/ctl")));
    }

    #[test]
    fn empty_argv_leftovers_are_not_the_destination() {
        // KERN_PROCARGS2 (macOS) keeps argc after setproctitle, so the slots
        // after the title read back as empty strings.
        let a = parse_ssh_argv(&[
            "ssh: /Users/me/.ssh/master-me@host:22 [mux]".into(),
            "".into(),
            "".into(),
        ]);
        assert_eq!(a.target, None, "the tunnel name is the fallback");
    }

    #[tokio::test]
    async fn ssh_g_turns_a_destination_into_a_host_and_port() {
        if std::process::Command::new("ssh")
            .arg("-V")
            .output()
            .is_err()
        {
            return; // no ssh here; nothing to resolve with
        }
        let ssh = SshArgs {
            target: Some("localhost".into()),
            ..Default::default()
        };
        let resolved = resolve(&ssh)
            .await
            .expect("ssh -G should resolve localhost");
        assert!(resolved.host.is_some(), "hostname line parsed");
        assert_eq!(resolved.port, Some(22));
    }

    #[test]
    fn the_deep_cfg_and_ctl_of_a_managed_config_survive() {
        let a = parse_ssh_argv(&argv(
            "ssh -F /run/user/1000/herdr/ssh/config -S /run/user/1000/herdr/ctl -C dev",
        ));
        assert_eq!(a.target.as_deref(), Some("dev"));
        assert_eq!(a.config.as_deref(), Some("/run/user/1000/herdr/ssh/config"));
        assert_eq!(a.control_path.as_deref(), Some("/run/user/1000/herdr/ctl"));
    }
}
