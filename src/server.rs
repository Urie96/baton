//! The local side: a long-lived unix socket listener, one task per connection.
//!
//! A connection carries one invocation, so there is no shared mutable state
//! between calls: cancellation is "the client went away", cleanup is "kill the
//! process group", and the config is re-read on every start.

use crate::config::{Config, Decision};
use crate::identity::Identity;
use crate::proto::{self, ErrMsg, Exit, Ready, Target, C2S, PROTO, S2C};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI32, Ordering};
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
        prepare_socket(&self.socket)?;
        let listener = UnixListener::bind(&self.socket)
            .with_context(|| format!("binding {}", self.socket.display()))?;
        restrict_mode(&self.socket)?;
        log(&format!(
            "listening on {} ({} actions)",
            self.socket.display(),
            config.actions.len()
        ));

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
}

async fn handle(stream: UnixStream, config: Arc<Config>) -> Result<()> {
    let identity = Identity::for_peer(&stream).await;
    if identity.peer_pid.is_some() && identity.ssh.is_none() {
        log(&format!(
            "warning: peer {:?} is not an ssh client; identity will be empty",
            identity.peer_exe
        ));
    }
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
    let hello =
        match tokio::time::timeout(HELLO_TIMEOUT, proto::read_frame::<_, C2S>(&mut rd)).await {
            Ok(Ok(C2S::Hello(hello))) => hello,
            Ok(Ok(C2S::Cancel)) => bail!("client cancelled before its hello"),
            Ok(Err(e)) => bail!("no hello: {e}"),
            Err(_) => bail!("no hello within {HELLO_TIMEOUT:?}"),
        };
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
    match action.tty.decide(hello.want_tty) {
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
        Decision::Yes => {
            // v1 streams pipes only; the pty path lands next.
            let _ = tx
                .send(S2C::Error(ErrMsg {
                    code: "tty_unsupported".into(),
                    message: "pty actions are not implemented yet".into(),
                }))
                .await;
            drop(tx);
            let _ = writer.await;
            return Ok(());
        }
        Decision::No => {}
    }

    let program = action.program_path();
    check_program(&program)?;

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&hello.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("BATON_ACTION", &hello.action)
        .env("BATON_PROTO", PROTO.to_string());
    for (key, value) in identity.env() {
        cmd.env(key, value);
    }
    if let Some(term) = &hello.term {
        cmd.env("TERM", term);
    }
    #[cfg(unix)]
    cmd.process_group(0); // its own group: one kill takes the whole tree down

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {}", program.display()))?;
    let pid = child.id().unwrap_or(0);
    let pgid = Arc::new(AtomicI32::new(pid as i32));

    // The client asked for this; tell it what it got before any output arrives.
    let _ = tx
        .send(S2C::Ready(ready(
            &hello,
            false,
            Some(pid),
            &identity,
            &config,
        )))
        .await;

    let mut pumps = Vec::new();
    if let Some(out) = child.stdout.take() {
        pumps.push(tokio::spawn(pump(out, tx.clone(), S2C::Stdout)));
    }
    if let Some(err) = child.stderr.take() {
        pumps.push(tokio::spawn(pump(err, tx.clone(), S2C::Stderr)));
    }

    // A client that hangs up or cancels takes the process group with it.
    let canceller = pgid.clone();
    let watch = tokio::spawn(async move {
        loop {
            match proto::read_frame::<_, C2S>(&mut rd).await {
                Ok(C2S::Cancel) => break,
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
        let _ = pump.await;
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
        "peer_argv": identity.ssh.as_ref().map(|s| s.argv.clone()),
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

fn log(line: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    eprintln!("baton[{now}] {line}");
}
