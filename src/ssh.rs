//! `baton ssh`: one command that owns both ends of the tunnel.
//!
//! Manual setup needs three things to agree — a `RemoteForward` in the local
//! `~/.ssh/config`, the path `baton serve` listens on, and `$BATON_SOCKET` in
//! the remote shell — on two machines, with no error until the first call
//! resets the connection. Here the ssh client is ours, so all three are chosen
//! once, in one process, and cannot disagree:
//!
//! ```text
//! baton ssh -p 2222 dev -- ls -l
//!   ↓
//! baton serve --socket $XDG_RUNTIME_DIR/.baton-ssh-<token>.sock   (in-process)
//! ssh -p 2222 -R /tmp/baton-dev-<token>.sock:$XDG_RUNTIME_DIR/.baton-ssh-<token>.sock \
//!     -o ControlMaster=no -o ControlPath=none -o ExitOnForwardFailure=yes \
//!     dev 'env BATON_SOCKET=/tmp/baton-dev-<token>.sock "$SHELL" -c '\''ls -l'\'''
//! ```
//!
//! Nothing is required on either side beyond the binary: no `ssh_config` line,
//! no `sshd_config` line, no file installed on the remote.

use crate::config::Config;
use crate::identity;
use crate::pty;
use crate::server;
use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

/// `sockaddr_un.sun_path` is 104 bytes on macOS and 108 on Linux, NUL included.
/// Both ends are filesystem paths that sshd has to accept, so stay well under.
const PATH_LIMIT: usize = 100;

/// The token is 20 random bytes as hex. It doubles as the `%C`-style hash suffix
/// `crate::client::target_hint` already knows: 40 hex characters after a `-`,
/// so `baton-dev-<token>.sock` still resolves to the destination `dev` when the
/// peer argv is unreadable.
const TOKEN_LEN: usize = 40;

pub async fn run(
    user_args: Vec<OsString>,
    config_path: PathBuf,
    socket: Option<PathBuf>,
) -> Result<i32> {
    // ssh's own argv, with a fake argv[0] so the scanner can be shared with the
    // server's identity code. Non-UTF-8 arguments are still passed to ssh
    // verbatim; they are only lossily converted for the scan.
    let text: Vec<String> = user_args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut argv = Vec::with_capacity(text.len() + 1);
    argv.push("ssh".to_string());
    argv.extend(text.iter().cloned());

    let Some(destination) = identity::destination_index(&argv) else {
        bail!(
            "no destination host in the ssh arguments\n\
             usage: baton ssh [ssh options] host [command…]\n\
             e.g.:  baton ssh -p 2222 dev -- ls -l"
        );
    };
    let at = destination - 1; // index into user_args
    let target = text[at].clone();

    refuse_what_we_cannot_own(&text[..at])?;

    let token = token()?;
    let local = socket.unwrap_or_else(|| local_socket(&token));
    let remote = remote_socket(&target, &token);

    // Our own leftovers first: a killed `baton ssh` never reached the
    // `remove_file` at the bottom of this function, and the token it used will
    // never be asked for again. One readdir, one connect each, and the live
    // sessions in the same directory are untouched.
    let _ = gc();

    // The local end lives in this process: bind first, then hand the socket to
    // the accept loop, then start ssh. If ssh never comes up, the listener dies
    // with us rather than lingering as a dead socket for the next call to find.
    server::set_quiet(true);
    let config = Arc::new(Config::load(&config_path)?);
    if config.actions.is_empty() {
        eprintln!(
            "baton: no actions in {} — the remote side will have nothing to run",
            config_path.display()
        );
    }
    let listener = server::bind(&local)?;
    let accept = tokio::spawn(server::serve(listener, config));

    let mut cmd = tokio::process::Command::new("ssh");
    // Ours, first: `-o` keeps the first value it is given, and the command line
    // is read before `~/.ssh/config`. Both matter here — a `ControlMaster auto`
    // in `Host *` would turn our `-R` into a forward on somebody else's master
    // (which outlives us), and a `ClearAllForwardings yes` written for scp would
    // drop it without a word.
    cmd.arg("-o").arg("ControlMaster=no");
    cmd.arg("-o").arg("ControlPath=none");
    cmd.arg("-o").arg("ClearAllForwardings=no");
    // A tunnel that failed to bind is not worth a shell: say so and exit.
    cmd.arg("-o").arg("ExitOnForwardFailure=yes");
    cmd.arg("-R")
        .arg(format!("{}:{}", remote.display(), local.display()));
    if wants_tty(&text[..at], &text[at + 1..]) {
        // We always send a remote command (that is how $BATON_SOCKET arrives), so
        // sshd will not allocate a pty by itself: ask for it when this is an
        // interactive session, exactly as plain `ssh host` would. (`-t` next to a
        // `-T` is a fatal error in ssh, so `wants_tty` steps aside for it.)
        cmd.arg("-t");
    }
    cmd.args(&user_args[..at]);
    cmd.arg(&user_args[at]);
    cmd.arg(bootstrap(&remote, remote_command(&text[at + 1..])));
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // Ctrl-C belongs to ssh (which forwards it to the remote tty); dying first
    // would take the local server down and leave ssh talking to nothing. The
    // disposition is changed *after* spawning, because a child inherits an
    // ignored signal across exec — ssh must get the SIGINT, we must not.
    let mut child = cmd.spawn().context("running ssh")?;
    ignore_sigint(true);
    let status = child.wait().await;
    ignore_sigint(false);
    accept.abort();
    let _ = std::fs::remove_file(&local);

    Ok(exit_code(status.context("waiting for ssh")?))
}

/// The remote half of the one-liner.
///
/// `env` instead of `export`, so a fish or csh login shell parses it too. Both
/// forms are a *single simple command* on purpose: `env VAR=… cmd1; cmd2` would
/// hand the variable to `cmd1` only, and `baton ssh dev 'a; b'` is a perfectly
/// ordinary thing to type.
///
/// The command itself runs under the user's shell with `-c`, which is exactly
/// what sshd would have done with it: no `sh -c` wrapper, so fish stays fish.
fn bootstrap(remote: &Path, command: &[String]) -> String {
    let sock = remote.display();
    if command.is_empty() {
        // A login shell, as plain `ssh host` would have started (sshd puts the
        // `-` in argv[0]; `-l` is the portable spelling of the same thing).
        format!("env BATON_SOCKET='{sock}' \"$SHELL\" -l")
    } else {
        format!(
            "env BATON_SOCKET='{sock}' \"$SHELL\" -c {}",
            single_quote(&command.join(" "))
        )
    }
}

/// `'…'`, with every embedded quote closed, escaped and reopened. The one form
/// POSIX shells, bash, zsh and fish all agree on (csh never does).
fn single_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The remote command as ssh would flatten it, minus one leading `--`.
///
/// ssh keeps a `--` that comes after the host as part of the command
/// (`ssh dev -- ls` runs `-- ls`), but `baton ssh dev -- ls` is what everybody
/// types, so the separator is dropped here instead of being handed to `env`.
fn remote_command(tail: &[String]) -> &[String] {
    match tail.first().map(String::as_str) {
        Some("--") => &tail[1..],
        _ => tail,
    }
}
/// with no remote command, and neither `-t`/`-T` already given.
fn wants_tty(options: &[String], command: &[String]) -> bool {
    if !command.is_empty() || !pty::is_tty(0) {
        return false;
    }
    !options.iter().any(|arg| {
        arg.strip_prefix('-')
            .is_some_and(|body| !body.starts_with('-') && body.contains(['t', 'T']))
    })
}

/// Flags that stop us from owning the connection: either ssh leaves before the
/// tunnel is ours (`-f`), or the remote command slot is already spoken for
/// (`-O`, `-W`, `-s`) and our bootstrap string would be read as one of them.
fn refuse_what_we_cannot_own(options: &[String]) -> Result<()> {
    for arg in options {
        let Some(body) = arg.strip_prefix('-') else {
            continue;
        };
        if body.is_empty() || body.starts_with('-') {
            continue;
        }
        for c in body.chars() {
            let why = match c {
                'f' => "ssh would background itself and the local server would exit with it",
                'O' => "a control command takes over the connection",
                'W' | 's' => "stdio forwarding and subsystems conflict with running a command",
                _ => continue,
            };
            bail!("baton ssh: `-{c}` is not supported here: {why}");
        }
    }
    Ok(())
}

/// A fresh 40-hex token per invocation: no stale socket can collide with it,
/// including one left by a session that was killed before it could clean up.
fn token() -> Result<String> {
    use std::io::Read as _;
    let mut buf = [0u8; TOKEN_LEN / 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("reading /dev/urandom for the tunnel token")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// The local end. Hidden (`.` prefix) so `baton run`'s `baton-*.sock` scan does
/// not mistake our listener for a tunnel endpoint.
fn local_name(token: &str) -> String {
    format!(".baton-ssh-{token}.sock")
}

fn local_socket(token: &str) -> PathBuf {
    local_dir().join(local_name(token))
}

/// Where the local ends live: `$XDG_RUNTIME_DIR` when the resulting path still
/// fits in `sun_path`, `/tmp` otherwise (macOS has no `XDG_RUNTIME_DIR`, and the
/// Nix runtime dir can be long).
fn local_dir() -> PathBuf {
    let longest = local_name(&"0".repeat(TOKEN_LEN));
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let dir = PathBuf::from(dir);
        if dir.join(&longest).as_os_str().len() <= PATH_LIMIT {
            return dir;
        }
    }
    PathBuf::from("/tmp")
}

/// The local listeners of `baton ssh` sessions that were killed before their
/// `remove_file` could run. Called at startup and by `baton gc`.
pub fn gc() -> Vec<PathBuf> {
    crate::client::prune_dead(&local_dir(), |name| {
        name.starts_with(".baton-ssh-") && name.ends_with(".sock")
    })
}

/// The remote end: `/tmp/baton-<name>-<token>.sock`.
///
/// The name is what `baton` on the remote side reports as the target, and the
/// directory is the one `baton run` already scans, so a shell that lost
/// `$BATON_SOCKET` (a `sudo -i`, a fresh login shell) can still find the tunnel.
fn remote_socket(target: &str, token: &str) -> PathBuf {
    let suffix = format!("-{token}.sock");
    let budget = PATH_LIMIT - "/tmp/baton-".len() - suffix.len();
    let mut name: String = target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    name.truncate(budget); // ASCII after the mapping above
    if name.is_empty() {
        name.push_str("host");
    }
    PathBuf::from(format!("/tmp/baton-{name}{suffix}"))
}

fn ignore_sigint(ignore: bool) {
    unsafe {
        libc::signal(
            libc::SIGINT,
            if ignore { libc::SIG_IGN } else { libc::SIG_DFL },
        );
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_remote_path_keeps_the_hash_suffix_and_the_length() {
        let tok = "a".repeat(TOKEN_LEN);
        let path = remote_socket("dev", &tok);
        assert_eq!(
            path.as_os_str().len(),
            "/tmp/baton-dev-".len() + tok.len() + ".sock".len()
        );
        assert_eq!(
            crate::client::target_hint(&path).as_deref(),
            Some("dev"),
            "the server must still read the destination out of the tunnel name"
        );
    }

    #[test]
    fn a_long_or_hostile_destination_still_fits_and_still_names_a_host() {
        let tok = "b".repeat(TOKEN_LEN);
        let long = "x".repeat(200);
        let path = remote_socket(&long, &tok);
        assert!(
            path.as_os_str().len() <= PATH_LIMIT,
            "{} bytes",
            path.as_os_str().len()
        );

        let path = remote_socket("user@some/odd host:2222", &tok);
        assert!(path.as_os_str().len() <= PATH_LIMIT);
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("baton-user_some_odd_host_2222-"), "{name}");
    }

    #[test]
    fn the_local_end_stays_out_of_the_tunnel_scan() {
        let path = local_socket(&"c".repeat(TOKEN_LEN));
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(".baton-ssh-"), "{name}");
        assert!(
            !name.starts_with("baton-"),
            "{name} would be mistaken for a tunnel"
        );
        assert!(path.as_os_str().len() <= PATH_LIMIT);
    }

    #[test]
    fn an_interactive_session_bootstrap_is_a_login_shell() {
        let sock = Path::new("/tmp/baton-dev-abc.sock");
        assert_eq!(
            bootstrap(sock, &[]),
            "env BATON_SOCKET='/tmp/baton-dev-abc.sock' \"$SHELL\" -l"
        );
    }

    #[test]
    fn a_command_bootstrap_hands_the_variable_to_the_whole_command() {
        let sock = Path::new("/tmp/baton-dev-abc.sock");
        // `env VAR=… echo $VAR; baton run …` would leave the second command
        // without the variable, so the command goes through `$SHELL -c`.
        assert_eq!(
            bootstrap(sock, &["echo $BATON_SOCKET; baton run echo hi".into()]),
            "env BATON_SOCKET='/tmp/baton-dev-abc.sock' \"$SHELL\" -c \
             'echo $BATON_SOCKET; baton run echo hi'"
        );
    }

    #[test]
    fn a_quote_in_the_command_cannot_end_the_command() {
        let sock = Path::new("/tmp/baton-dev-abc.sock");
        assert_eq!(
            bootstrap(sock, &["it's".into()]),
            "env BATON_SOCKET='/tmp/baton-dev-abc.sock' \"$SHELL\" -c 'it'\\''s'"
        );
    }

    #[test]
    fn a_hostile_command_survives_a_real_shell_unchanged() {
        // Quotes, `&&`, `;`, pipes, globs, `$`: everything a remote command may
        // contain has to reach the remote shell as typed.
        let nasty = r#"echo 'it'"'"'s' && echo "a  b" ; printf %s *$HOME|cat"#;
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf %s {}", single_quote(nasty)))
            .output()
            .expect("/bin/sh should be runnable");
        assert!(out.status.success(), "{:?}", out);
        assert_eq!(String::from_utf8_lossy(&out.stdout), nasty);
    }

    #[test]
    fn a_separator_after_the_host_is_not_part_of_the_command() {
        let t = |s: &[&str]| {
            let owned: Vec<String> = s.iter().map(|x| x.to_string()).collect();
            remote_command(&owned).to_vec()
        };
        assert_eq!(t(&["--", "ls", "-l"]), vec!["ls", "-l"]);
        assert_eq!(t(&["ls", "-l"]), vec!["ls", "-l"]);
        assert!(t(&[]).is_empty());
    }

    #[test]
    fn we_refuse_flags_that_take_the_connection_away() {
        for bad in ["-fN", "-O", "-W", "-s", "-4f"] {
            assert!(
                refuse_what_we_cannot_own(&[bad.to_string()]).is_err(),
                "{bad} should be refused"
            );
        }
        for ok in [
            "-p",
            "2222",
            "-tt",
            "-v",
            "-o",
            "ForwardAgent=yes",
            "--",
            "-L",
        ] {
            assert!(
                refuse_what_we_cannot_own(&[ok.to_string()]).is_ok(),
                "{ok} should be accepted"
            );
        }
    }
}
