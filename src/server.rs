//! The local side: a long-lived unix socket listener, one task per connection.
//!
//! A connection carries one invocation, so there is no shared mutable state
//! between calls: cancellation is "the client went away", cleanup is "kill the
//! process group", and the config is re-read on every start.

use crate::config::{Config, Decision};
use crate::identity::Identity;
use crate::proto::{self, ErrMsg, Exit, Ready, Target, C2S, PROTO, S2C};
use crate::pty;
use anyhow::{anyhow, bail, Context, Result};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};

/// Connections handled at once. A local action is not a web service.
const MAX_CONNECTIONS: usize = 16;

/// How long a client may take to send its `Hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Grace between SIGTERM and SIGKILL when we take a process group down.
const KILL_GRACE: Duration = Duration::from_secs(2);

pub struct Server {
    pub config_path: PathBuf,
    pub socket: PathBuf,
}

impl Server {
    pub async fn run(self) -> Result<()> {
        let config = Arc::new(Config::load(&self.config_path)?);
        let listener = bind(&self.socket)?;
        // The path is ours from here until this function returns: give it back
        // on the way out. Crashes and `SIGKILL` still skip this, which is why
        // `prepare_socket` and `baton gc` keep their own checks.
        let _cleanup = UnlinkOnExit::new(&self.socket);
        log(&format!(
            "listening on {} ({} actions)",
            self.socket.display(),
            config.actions.len()
        ));
        // Forward target and listener path are two places that must agree, on
        // two different machines, and a mismatch is invisible until a call
        // resets the connection. Print the line that cannot disagree.
        log(&format!(
            "the ssh client must forward to exactly this path, e.g.: RemoteForward \
             /tmp/baton-%n-%C.sock {}",
            self.socket.display()
        ));
        // `select!`, not a bare `serve`: the point of the guard above is lost
        // if a signal takes the process down between two `accept` calls.
        tokio::select! {
            result = serve(listener, config) => result,
            signal = shutdown_signal() => {
                log(&format!("{} received, shutting down", signal));
                Ok(())
            }
        }
    }
}

/// Remove the socket file when this process exits on purpose.
///
/// Only an exit that reaches `Drop` counts. An exit handler cannot cover a
/// crash, a `SIGKILL` or a dropped link — for those the file is left to
/// [`prepare_socket`] on the next start and to `baton gc`.
struct UnlinkOnExit {
    path: PathBuf,
    /// `(dev, ino)` of the file we bound. A rebound path holds a different
    /// inode, so a takeover that happens before we die keeps its socket.
    id: Option<(u64, u64)>,
}

impl UnlinkOnExit {
    fn new(path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        let id = std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        Self {
            path: path.to_path_buf(),
            id,
        }
    }
}

impl Drop for UnlinkOnExit {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let Some(id) = self.id else { return };
        // `symlink_metadata`: never follow a link somebody put in our place.
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return;
        };
        if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != id {
            return;
        }
        if std::fs::remove_file(&self.path).is_err() {
            log(&format!("could not remove {}", self.path.display()));
        }
    }
}

/// SIGINT/SIGTERM, in `baton serve` only.
///
/// Deliberately not part of [`serve`]: `baton ssh` runs that accept loop in
/// its own process and leaves SIGINT to ssh, so a handler shared with it would
/// either swallow the user's Ctrl-C or be dead weight.
async fn shutdown_signal() -> &'static str {
    use tokio::signal::unix::{signal, SignalKind};
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    match signal(SignalKind::terminate()) {
        Ok(mut term) => tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = interrupt => "SIGINT",
        },
        Err(e) => {
            // No SIGTERM handler: Ctrl-C alone still gets a clean exit.
            log(&format!("cannot watch SIGTERM: {e}"));
            let _ = interrupt.await;
            "SIGINT"
        }
    }
}

/// Bind the listening socket, refusing to hide behind a stale file.
///
/// Split from [`serve`] because `baton ssh` binds it in its own process: the
/// local end must exist before ssh starts, and must die with it.
pub fn bind(socket: &Path) -> Result<UnixListener> {
    prepare_socket(socket)?;
    let listener =
        UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    restrict_mode(socket)?;
    Ok(listener)
}

/// Accept connections until the process goes away: one task per invocation.
pub async fn serve(listener: UnixListener, config: Arc<Config>) -> Result<()> {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                log(&format!("accept failed: {e}"));
                continue;
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            log("refusing connection: too many in flight");
            drop(stream);
            continue;
        };
        let config = config.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, config).await {
                log(&format!("connection error: {e}"));
            }
            drop(permit);
        });
    }
}

async fn handle(mut stream: UnixStream, config: Arc<Config>) -> Result<()> {
    // The Hello carries the tunnel-derived target hint, so read it before
    // asking the peer process who it is.
    let hello =
        match tokio::time::timeout(HELLO_TIMEOUT, proto::read_frame::<_, C2S>(&mut stream)).await {
            Ok(Ok(C2S::Hello(hello))) => hello,
            Ok(Ok(C2S::Cancel)) => bail!("client cancelled before its hello"),
            Ok(Ok(C2S::Stdin(_) | C2S::Resize { .. })) => {
                bail!("client sent a data frame before its hello")
            }
            // Nobody said anything before the connection closed. That is not a
            // failed call: it is a liveness probe (`baton gc`, the tunnel scan
            // in `baton run`) or a client killed before its hello, and there is
            // no peer left to tell either way.
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => {
                // Best effort: an unparseable Hello is usually version skew, and the
                // peer can still read an Error frame. Say what to do about it.
                let mut stream = stream;
                let _ = proto::write_frame(
                    &mut stream,
                    &S2C::Error(ErrMsg {
                        code: "hello_format".into(),
                        message: format!(
                            "cannot parse the hello ({e}); both sides must run the same baton \
                         build (server speaks proto {PROTO})"
                        ),
                    }),
                )
                .await;
                bail!("no hello: {e}");
            }
            Err(_) => bail!("no hello within {HELLO_TIMEOUT:?}"),
        };

    let identity = Identity::for_peer(&stream, hello.target_hint.as_deref()).await;
    log(&format!(
        "connection from pid {:?} ({:?}) target={:?}{}",
        identity.peer_pid,
        identity.peer_exe,
        identity.ssh.as_ref().and_then(|s| s.target.clone()),
        identity
            .note
            .as_ref()
            .map(|n| format!(" — {n}"))
            .unwrap_or_default()
    ));

    let (mut rd, wr) = stream.into_split();
    if hello.proto != PROTO {
        let mut wr = wr;
        return send_error(
            &mut wr,
            "proto",
            format!("protocol {} != {}", hello.proto, PROTO),
        )
        .await;
    }

    let (tx, rx) = mpsc::channel::<S2C>(64);
    let writer = tokio::spawn(write_loop(wr, rx));

    // `baton list` / `baton doctor`: answer who we are, run nothing.
    if hello.action == INFO_ACTION {
        let _ = tx
            .send(S2C::Ready(ready(&hello, false, None, &identity, &config)))
            .await;
        let _ = tx
            .send(S2C::Exit(Exit {
                code: Some(0),
                signal: None,
                timed_out: false,
            }))
            .await;
        drop(tx);
        let _ = writer.await;
        return Ok(());
    }

    let action = match config.action(&hello.action) {
        Ok(action) => action,
        Err(_) => {
            let _ = tx
                .send(S2C::Error(ErrMsg {
                    code: "unknown_action".into(),
                    message: format!(
                        "no action `{}`; known: {}",
                        hello.action,
                        names(&config).join(", ")
                    ),
                }))
                .await;
            drop(tx);
            let _ = writer.await;
            return Ok(());
        }
    };

    // The client asks, the policy decides.
    let wants_pty = match action.tty.decide(hello.want_tty) {
        Decision::RefusedNeedsTty => {
            let _ = tx
                .send(S2C::Error(ErrMsg {
                    code: "needs_tty".into(),
                    message: format!("action `{}` needs a terminal", hello.action),
                }))
                .await;
            drop(tx);
            let _ = writer.await;
            return Ok(());
        }
        Decision::Yes => true,
        Decision::No => false,
    };

    let program = action.program_path();
    check_program(&program)?;

    // The pty is kept alive here: its master fds are what the child's output
    // arrives on and what the client's keystrokes are written to.
    let mut master: Option<std::os::fd::OwnedFd> = None;
    let mut child = if wants_pty {
        let (cols, rows) = match (hello.cols, hello.rows) {
            (0, _) | (_, 0) => pty::DEFAULT_SIZE,
            size => size,
        };
        let handle = pty::open(cols, rows).context("allocating a pty")?;
        let slave_fd = handle.slave.as_raw_fd();
        let cmd = pty_command(&program, &hello, &identity, slave_fd)?;
        let child = tokio::process::Command::from(cmd)
            .spawn()
            .with_context(|| format!("spawning {}", program.display()))?;
        // Only the child may hold the slave: the pty reaches EOF when the last
        // slave fd closes, and a lingering copy in the parent would hang the pump.
        drop(handle.slave);
        master = Some(handle.master);
        child
    } else {
        tokio::process::Command::from(plain_command(&program, &hello, &identity))
            .spawn()
            .with_context(|| format!("spawning {}", program.display()))?
    };
    let pid = child.id().unwrap_or(0);
    let pgid = Arc::new(AtomicI32::new(pid as i32));

    // The client asked for this; tell it what it got before any output arrives.
    let _ = tx
        .send(S2C::Ready(ready(
            &hello,
            wants_pty,
            Some(pid),
            &identity,
            &config,
        )))
        .await;

    let mut pumps = Vec::new();
    let mut stdin_tx = None;
    let master_fd: Option<RawFd> = master.as_ref().map(|m| m.as_raw_fd());
    if let Some(handle) = &master {
        // One dup for reads, one for writes: the pty is a single fd, and tokio
        // wants ownership of each direction.
        let read = dup_file(handle.as_raw_fd())?;
        pumps.push(tokio::spawn(pump_pty(
            tokio::fs::File::from_std(read),
            tx.clone(),
        )));
        let write = dup_file(handle.as_raw_fd())?;
        let (to_pty, mut from_client) = mpsc::channel::<Vec<u8>>(64);
        stdin_tx = Some(to_pty);
        tokio::spawn(async move {
            let mut write = tokio::fs::File::from_std(write);
            while let Some(bytes) = from_client.recv().await {
                use tokio::io::AsyncWriteExt as _;
                if write.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
    } else {
        if let Some(out) = child.stdout.take() {
            pumps.push(tokio::spawn(pump(out, tx.clone(), S2C::Stdout)));
        }
        if let Some(err) = child.stderr.take() {
            pumps.push(tokio::spawn(pump(err, tx.clone(), S2C::Stderr)));
        }
    }

    // A client that hangs up or cancels takes the process group with it.
    let canceller = pgid.clone();
    let watch = tokio::spawn(async move {
        loop {
            match proto::read_frame::<_, C2S>(&mut rd).await {
                Ok(C2S::Cancel) => break,
                Ok(C2S::Stdin(bytes)) => {
                    if let Some(tx) = &stdin_tx {
                        if tx.send(bytes).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(C2S::Resize { cols, rows }) => {
                    if let Some(fd) = master_fd {
                        pty::set_size(fd, cols, rows);
                    }
                }
                Ok(C2S::Hello(_)) => continue,
                Err(_) => break,
            }
        }
        kill_group(canceller.load(Ordering::Relaxed), libc::SIGTERM);
    });

    let mut timed_out = false;
    let status = match tokio::time::timeout(action.timeout(), child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => return Err(anyhow!("waiting for {}: {e}", program.display())),
        Err(_) => {
            timed_out = true;
            kill_group(pgid.load(Ordering::Relaxed), libc::SIGTERM);
            tokio::time::sleep(KILL_GRACE).await;
            kill_group(pgid.load(Ordering::Relaxed), libc::SIGKILL);
            child.wait().await?
        }
    };
    watch.abort();

    for pump in pumps {
        // A finished action must never wait on a stream that will not close.
        let _ = tokio::time::timeout(KILL_GRACE, pump).await;
    }

    #[cfg(unix)]
    let (code, signal) = {
        use std::os::unix::process::ExitStatusExt;
        (status.code(), status.signal())
    };
    #[cfg(not(unix))]
    let (code, signal) = (status.code(), None);

    let exit = Exit {
        code,
        signal,
        timed_out,
    };
    audit(&config, &hello, &identity, code, timed_out);
    log(&format!(
        "{} from {:?} → code={:?} signal={:?}{}",
        hello.action,
        identity.ssh.as_ref().and_then(|s| s.target.clone()),
        code,
        signal,
        if timed_out { " (timed out)" } else { "" }
    ));
    let _ = tx.send(S2C::Exit(exit)).await;
    drop(tx);
    let _ = writer.await;
    Ok(())
}

/// Action name reserved for identity queries (`baton list`, `baton doctor`).
pub const INFO_ACTION: &str = "__info";

fn ready(
    hello: &proto::Hello,
    tty: bool,
    pid: Option<u32>,
    identity: &Identity,
    config: &Config,
) -> Ready {
    Ready {
        proto: PROTO,
        tty,
        pid,
        peer_pid: identity.peer_pid,
        server_host: hostname(),
        target: identity.ssh.as_ref().map(|ssh| Target {
            typed: ssh.target.clone(),
            host: identity.resolved.as_ref().and_then(|r| r.host.clone()),
            port: identity.resolved.as_ref().and_then(|r| r.port),
            user: identity.resolved.as_ref().and_then(|r| r.user.clone()),
            proxy_jump: identity
                .resolved
                .as_ref()
                .and_then(|r| r.proxy_jump.clone()),
            config: ssh.config.clone(),
            control_path: ssh.control_path.clone(),
        }),
        actions: names(config),
        request: hello.action.clone(),
        identity_note: identity.note.clone(),
    }
}

async fn write_loop(mut wr: tokio::net::unix::OwnedWriteHalf, mut rx: mpsc::Receiver<S2C>) {
    while let Some(msg) = rx.recv().await {
        if proto::write_frame(&mut wr, &msg).await.is_err() {
            return;
        }
    }
    let _ = wr.shutdown().await;
}

/// A pty merges everything into one stream; EIO after the child exits is EOF.
async fn pump_pty(mut src: tokio::fs::File, tx: mpsc::Sender<S2C>) {
    use tokio::io::AsyncReadExt as _;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match src.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if tx.send(S2C::Pty(buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
            Err(e) if pty::is_eof(&e) => break,
            Err(_) => break,
        }
    }
}

fn dup_file(fd: RawFd) -> io::Result<std::fs::File> {
    let dup = unsafe { libc::dup(fd) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(dup) })
}

/// A pipe-run action: stdin closed, streams kept apart.
fn plain_command(
    program: &Path,
    hello: &proto::Hello,
    identity: &Identity,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    // Piped, not inherited: the action's output belongs in Stdout/Stderr frames
    // for the client. An inherited fd would also break whenever the server's own
    // stdout is a pipe nobody reads: the child would die of SIGPIPE instead.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    fill_command(&mut cmd, hello, identity);
    cmd
}

/// A tty action: the pty's slave is all three fds, and the child leads the session.
fn pty_command(
    program: &Path,
    hello: &proto::Hello,
    identity: &Identity,
    slave: RawFd,
) -> Result<std::process::Command> {
    let mut cmd = std::process::Command::new(program);
    cmd.stdin(Stdio::from(dup_file(slave)?))
        .stdout(Stdio::from(dup_file(slave)?))
        .stderr(Stdio::from(dup_file(slave)?));
    fill_command(&mut cmd, hello, identity);
    unsafe {
        use std::os::unix::process::CommandExt as _;
        cmd.pre_exec(|| pty::claim_controlling_tty());
    }
    Ok(cmd)
}

fn fill_command(cmd: &mut std::process::Command, hello: &proto::Hello, identity: &Identity) {
    cmd.args(&hello.args)
        .env("BATON_ACTION", &hello.action)
        .env("BATON_PROTO", PROTO.to_string());
    for (key, value) in identity.env() {
        cmd.env(key, value);
    }
    if let Some(term) = &hello.term {
        cmd.env("TERM", term);
    }
}

async fn pump<R>(mut src: R, tx: mpsc::Sender<S2C>, wrap: fn(Vec<u8>) -> S2C)
where
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match src.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(wrap(buf[..n].to_vec())).await.is_err() {
                    break; // client gone; the watcher will take the child down
                }
            }
        }
    }
}

async fn send_error(
    wr: &mut tokio::net::unix::OwnedWriteHalf,
    code: &str,
    message: String,
) -> Result<()> {
    proto::write_frame(
        wr,
        &S2C::Error(ErrMsg {
            code: code.into(),
            message,
        }),
    )
    .await?;
    let _ = wr.shutdown().await;
    Ok(())
}

fn names(config: &Config) -> Vec<String> {
    config.actions.keys().cloned().collect()
}

/// A stale socket from a crashed server must not look like a live one.
fn prepare_socket(path: &Path) -> Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        return Ok(());
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => bail!(
            "another baton server is already listening on {}",
            path.display()
        ),
        Err(_) => {
            std::fs::remove_file(path)
                .with_context(|| format!("removing stale {}", path.display()))?;
        }
    }
    Ok(())
}

fn restrict_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 600 {}", path.display()))
}

fn check_program(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .with_context(|| format!("action program {} is not readable", path.display()))?;
    if !meta.is_file() {
        bail!("action program {} is not a regular file", path.display());
    }
    if meta.permissions().mode() & 0o111 == 0 {
        bail!("action program {} is not executable", path.display());
    }
    Ok(())
}

fn kill_group(pgid: i32, signal: i32) {
    if pgid <= 0 {
        return;
    }
    // Negative pid: the whole process group, so `rsync --rsync-path …` children die too.
    unsafe {
        libc::kill(-pgid, signal);
    }
}

fn audit(
    config: &Config,
    hello: &proto::Hello,
    identity: &Identity,
    code: Option<i32>,
    timed_out: bool,
) {
    use std::io::Write as _;
    let record = serde_json::json!({
        "ts": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
        "action": hello.action,
        "args": hello.args,
        "peer_pid": identity.peer_pid,
        "peer_exe": identity.peer_exe,
        "peer_argv": identity.peer_argv.clone(),
        "target": identity.ssh.as_ref().and_then(|s| s.target.clone()),
        "host": identity.resolved.as_ref().and_then(|r| r.host.clone()),
        "cols": hello.cols,
        "rows": hello.rows,
        "exit": code,
        "timed_out": timed_out,
    });
    // The audit trail must never be the reason a call fails.
    let path = config.audit_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{record}");
    }
}

fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).ok().map(str::to_string)
}

/// `baton ssh` runs this server in the foreground of an interactive session:
/// there, a log line on stderr lands in the middle of the remote shell.
static QUIET: AtomicBool = AtomicBool::new(false);

pub fn set_quiet(quiet: bool) {
    QUIET.store(quiet, Ordering::Relaxed);
}

fn log(line: &str) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    eprintln!("baton[{now}] {line}");
}

#[cfg(test)]
mod tests {
    use super::UnlinkOnExit;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    /// A directory of our own, so a test never touches the real `$TMPDIR`.
    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "baton-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_socket_we_bound_goes_away_with_us() {
        let dir = scratch("unlink");
        let path = dir.join("baton.sock");
        let listener = UnixListener::bind(&path).unwrap();
        {
            let _guard = UnlinkOnExit::new(&path);
        }
        assert!(!path.exists(), "the listening socket should be gone");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_somebody_rebound_is_not_ours_to_remove() {
        let dir = scratch("rebind");
        let path = dir.join("baton.sock");
        let first = UnixListener::bind(&path).unwrap();
        let guard = UnlinkOnExit::new(&path);
        // The `%C`-style takeover: same name, different file underneath.
        std::fs::remove_file(&path).unwrap();
        let second = UnixListener::bind(&path).unwrap();
        drop(guard);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(
            meta.file_type().is_socket(),
            "the rebound socket must survive our exit"
        );
        drop((first, second));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A path we never bound (nothing there when the guard was made) is not a
    /// file to tidy up later.
    #[test]
    fn a_socket_that_appeared_after_us_is_left_alone() {
        let dir = scratch("late");
        let path = dir.join("baton.sock");
        let guard = UnlinkOnExit::new(&path);
        let listener = UnixListener::bind(&path).unwrap();
        drop(guard);
        assert!(path.exists(), "somebody else's socket must stay");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
