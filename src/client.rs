//! The remote side: find the socket the tunnel exposed, send one request, and
//! forward the streams back so the caller sees a normal command.

use crate::proto::{self, ErrMsg, Exit, Hello, Ready, C2S, PROTO, S2C};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::pty;

pub struct Run {
    pub action: String,
    pub args: Vec<String>,
    pub socket: Option<PathBuf>,
    /// `None` means "ask for a tty only if I have one".
    pub tty: Option<bool>,
}

/// Where the socket path came from. `list` and `doctor` print it, because "the
/// tunnel is up but I am looking at the wrong one" is the failure mode this
/// project exists to make visible instead of mysterious.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `--socket` on this command line.
    Flag,
    /// `$BATON_SOCKET`: `SetEnv` in ~/.ssh/config, accepted by sshd, so the
    /// path arrived over the connection that created it.
    Env,
    /// `$TMPDIR/baton-*.sock`, newest first. A guess, possibly across machines.
    Scan,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Flag => "--socket",
            Source::Env => "$BATON_SOCKET",
            Source::Scan => "scanned",
        }
    }
}

/// One primary path plus the fallbacks, and where they came from.
#[derive(Debug)]
pub struct Discovered {
    pub primary: PathBuf,
    pub others: Vec<PathBuf>,
    pub source: Source,
}

impl Discovered {
    fn single(primary: PathBuf, source: Source) -> Self {
        Discovered {
            primary,
            others: Vec::new(),
            source,
        }
    }
}

pub async fn run(run: Run) -> Result<i32> {
    let found = discover(run.socket.clone())?;
    let candidates: Vec<PathBuf> = std::iter::once(found.primary.clone())
        .chain(found.others.iter().cloned())
        .collect();
    // More than one tunnel means more than one ssh client may be forwarding to
    // this host; they are not interchangeable, so say which one answered
    // instead of quietly acting on another machine's screen.
    let announce = candidates.len() > 1;
    if announce {
        eprintln!(
            "baton: note: {} baton socket(s) visible, newest first: {}",
            candidates.len(),
            candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // A socket file with no listener behind it (the state after a reconnect) is
    // not fatal: skip it. A socket that *accepts* and then hangs up is
    // somebody's live tunnel with a broken forward, so that one is reported
    // rather than silently replaced by another machine's endpoint.
    let mut last: Option<anyhow::Error> = None;
    for (index, path) in candidates.iter().enumerate() {
        match UnixStream::connect(path).await {
            Ok(stream) => return session(stream, path, &run, announce).await,
            Err(e) => {
                // A path from `$BATON_SOCKET` was chosen by this session's ssh,
                // not by a race against other machines, so the things worth
                // checking are the two directives that have to agree.
                let hint = if found.source == Source::Env {
                    " (from $BATON_SOCKET: it must name the same file as RemoteForward in \
                     ~/.ssh/config, and sshd needs `AcceptEnv BATON_SOCKET`)"
                } else {
                    match e.kind() {
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe => {
                            " (the tunnel is up but nothing is behind it: is `baton serve` running \
                             on the machine that owns the ssh client?)"
                        }
                        std::io::ErrorKind::ConnectionRefused => {
                            " (dead tunnel endpoint; reconnect creates a fresh one)"
                        }
                        _ => "",
                    }
                };
                if index + 1 < candidates.len() {
                    eprintln!("baton: {}: {e}{hint}; skipping", path.display());
                }
                last = Some(anyhow!("connecting to {}: {e}{hint}", path.display()));
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no usable baton socket")))
}

async fn session(mut stream: UnixStream, path: &Path, run: &Run, announce: bool) -> Result<i32> {
    let want_tty = run.tty.unwrap_or_else(|| pty::is_tty(0) && pty::is_tty(1));
    let (cols, rows) = pty::size(1).unwrap_or((0, 0));
    let hello = C2S::Hello(Hello {
        proto: PROTO,
        action: run.action.clone(),
        args: run.args.clone(),
        want_tty,
        cols,
        rows,
        term: std::env::var("TERM").ok(),
        target_hint: target_hint(path),
    });
    proto::write_frame(&mut stream, &hello)
        .await
        .map_err(|e| tunnel_dead(path, e))?;

    // The socket is split so Ctrl-C can send `Cancel` while the main loop keeps
    // reading: that lets the server kill the process group and report an exit.
    let (mut rd, wr) = stream.into_split();
    let writer = Arc::new(Mutex::new(wr));
    let canceller = writer.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let mut wr = canceller.lock().await;
            let _ = proto::write_frame(&mut *wr, &C2S::Cancel).await;
        }
    });

    // `_raw` is a guard, not a value: holding it is the point, because its Drop
    // puts the terminal back however we leave the loop.
    let mut _raw: Option<pty::RawMode> = None;
    let mut greeted = false;

    loop {
        let msg: S2C = match proto::read_frame(&mut rd).await {
            Ok(msg) => msg,
            // Nothing answered before the first frame: the endpoint is a live
            // sshd whose forward target is not a live `baton serve`. That is a
            // different failure from a server that died mid-call, and it is the
            // one the user can fix.
            Err(e) if !greeted => return Err(tunnel_dead(path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                bail!("server closed the connection without an exit status")
            }
            Err(e) => return Err(e).context("reading from the server"),
        };
        match msg {
            S2C::Ready(ready) => {
                greeted = true;
                if ready.proto != PROTO {
                    bail!("server speaks proto {} (we speak {PROTO})", ready.proto);
                }
                if announce {
                    eprintln!(
                        "baton: using {} (on {})",
                        path.display(),
                        ready.server_host.as_deref().unwrap_or("an unknown host")
                    );
                }
                if ready.tty {
                    start_pty_pumps(writer.clone());
                    _raw = pty::RawMode::enter(0);
                }
            }
            S2C::Stdout(data) => {
                let mut out = tokio::io::stdout();
                out.write_all(&data).await?;
                out.flush().await?;
            }
            S2C::Pty(data) => {
                let mut out = tokio::io::stdout();
                out.write_all(&data).await?;
                out.flush().await?;
            }
            S2C::Stderr(data) => {
                let mut err = tokio::io::stderr();
                err.write_all(&data).await?;
                err.flush().await?;
            }
            S2C::Exit(exit) => return Ok(exit_code(&exit)),
            S2C::Error(ErrMsg { code, message }) => {
                eprintln!("baton: {message}");
                return Ok(match code.as_str() {
                    "needs_tty" => 64,
                    "unknown_action" => 65,
                    "proto" => 67,
                    "tty_unsupported" => 68,
                    _ => 67,
                });
            }
        }
    }
}

/// The tunnel accepted the connection and then closed it without a word: the
/// ssh client forwarded to a socket that is not a live `baton serve`. Name the
/// endpoint and the path to compare, because a bare `ECONNRESET` sends people
/// looking at the remote machine instead of the one whose screen they want.
fn tunnel_dead(path: &Path, e: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(e).context(format!(
        "{}: the tunnel is up but nothing behind it answered; the RemoteForward \
         destination on the machine that owns this ssh client must be the path \
         `baton serve` listens on there",
        path.display()
    ))
}

/// What `baton list` found. Dead endpoints are counted, not printed one by one:
/// a `/tmp` full of stale `baton-*.sock` files is the normal state after a few
/// reconnects, and each one is not worth an error line.
#[derive(Default)]
pub struct Found {
    pub alive: Vec<(PathBuf, Ready)>,
    pub dead: Vec<PathBuf>,
    /// Where the attempted path(s) came from; `None` when there were none.
    pub source: Option<Source>,
}

impl Found {
    pub fn is_empty(&self) -> bool {
        self.alive.is_empty() && self.dead.is_empty()
    }
}

/// Keys upstream and terminal resizes, both as frames. The stdin pump runs even
/// when stdin is a pipe: `printf 'y\n' | baton run ask --tty` is a real use.
fn start_pty_pumps(writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>) {
    let keys = writer.clone();
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut wr = keys.lock().await;
                    if proto::write_frame(&mut *wr, &C2S::Stdin(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let sizes = writer;
    tokio::spawn(async move {
        let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
        else {
            return;
        };
        while sig.recv().await.is_some() {
            let (cols, rows) = pty::size(1).unwrap_or((0, 0));
            let mut wr = sizes.lock().await;
            if proto::write_frame(&mut *wr, &C2S::Resize { cols, rows })
                .await
                .is_err()
            {
                break;
            }
        }
    });
}

/// `baton list` / `baton doctor`: ask identity-only questions, run nothing.
pub async fn info(socket: Option<PathBuf>) -> Result<Found> {
    let discovered = discover(socket)?;
    let mut found = Found {
        source: Some(discovered.source),
        ..Found::default()
    };
    for candidate in std::iter::once(discovered.primary).chain(discovered.others) {
        match ask_info(&candidate).await {
            Ok(ready) => found.alive.push((candidate, ready)),
            Err(_) => found.dead.push(candidate),
        }
    }
    Ok(found)
}

async fn ask_info(path: &Path) -> Result<Ready> {
    let mut stream = UnixStream::connect(path).await?;
    let hello = C2S::Hello(Hello {
        proto: PROTO,
        action: crate::server::INFO_ACTION.to_string(),
        args: Vec::new(),
        want_tty: false,
        cols: 0,
        rows: 0,
        term: None,
        target_hint: target_hint(path),
    });
    proto::write_frame(&mut stream, &hello).await?;
    loop {
        let frame = proto::read_frame::<_, S2C>(&mut stream)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    anyhow!(
                    "server closed before answering ({e}); are both sides the same baton build? \
                     compare `baton --version`"
                )
                } else {
                    anyhow!(e)
                }
            })?;
        match frame {
            S2C::Ready(ready) => return Ok(ready),
            S2C::Error(ErrMsg { message, .. }) => return Err(anyhow!(message)),
            S2C::Exit(_) => bail!("server answered with no identity"),
            _ => continue,
        }
    }
}

/// `/tmp/baton-<name>-<%C>.sock` (or `/tmp/baton-<name>.sock`) → `Some(name)`.
/// The tunnel name is the only place a ControlMaster leaves the destination:
/// it rewrites its own argv, so /proc/<pid>/cmdline no longer has it.
pub(crate) fn target_hint(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("baton-")?.strip_suffix(".sock")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((head, tail)) = rest.rsplit_once('-') {
        let looks_hashed = tail.len() == 40 && tail.chars().all(|c| c.is_ascii_hexdigit());
        if looks_hashed && !head.is_empty() {
            return Some(head.to_string());
        }
    }
    Some(rest.to_string())
}

fn exit_code(exit: &Exit) -> i32 {
    if exit.timed_out {
        return 124;
    }
    if let Some(code) = exit.code {
        return code;
    }
    match exit.signal {
        Some(sig) => 128 + sig,
        None => 1,
    }
}

/// `--socket`, then `$BATON_SOCKET`, then the tunnels visible in `$TMPDIR`.
/// Anything ambiguous is an error: silently picking one wastes hours.
pub fn discover(explicit: Option<PathBuf>) -> Result<Discovered> {
    resolve(explicit, std::env::var_os("BATON_SOCKET"), scan_tunnels)
}

/// The resolution itself, with the environment passed in so it can be tested
/// without mutating this process's env (see the tests at the bottom).
fn resolve(
    explicit: Option<PathBuf>,
    env: Option<std::ffi::OsString>,
    scan: impl FnOnce() -> Vec<PathBuf>,
) -> Result<Discovered> {
    if let Some(path) = explicit {
        return Ok(Discovered::single(path, Source::Flag));
    }
    // An empty value is not a path. It means `SendEnv` of an unset variable, or
    // `AcceptEnv` missing on sshd after `SetEnv` sent one; `doctor` shows the
    // raw value, so falling back to the scan here is the least surprising thing.
    if let Some(value) = env.filter(|v| !v.is_empty()) {
        return Ok(Discovered::single(PathBuf::from(value), Source::Env));
    }
    let mut found = scan();
    if found.is_empty() {
        bail!(
            "no baton socket found in {}. Is the reverse tunnel up? \
             (Host block needs: RemoteForward {}/baton-%n-%C.sock <local socket>) \
             or set BATON_SOCKET (`SetEnv BATON_SOCKET=<same path>` plus \
             `AcceptEnv BATON_SOCKET` on sshd).",
            tmpdir().display(),
            tmpdir().display()
        );
    }
    // Newest first: the tunnel just created is the one you are sitting in.
    found.sort_by_key(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    found.reverse();
    let primary = found.remove(0);
    Ok(Discovered {
        primary,
        others: found,
        source: Source::Scan,
    })
}

fn scan_tunnels() -> Vec<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    let dir = tmpdir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("baton-") || !name.ends_with(".sock") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_socket() {
            continue;
        }
        out.push(path);
    }
    out
}

fn tmpdir() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

#[cfg(test)]
mod tests {
    use super::target_hint;
    use super::{resolve, Source};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn scanned(items: &[&str]) -> Vec<PathBuf> {
        items.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn flag_beats_env_and_env_beats_scanning() {
        let d = resolve(
            Some("/tmp/flag.sock".into()),
            Some("/tmp/env.sock".into()),
            || scanned(&["/tmp/scanned.sock"]),
        )
        .unwrap();
        assert_eq!(d.primary, Path::new("/tmp/flag.sock"));
        assert_eq!(d.source, Source::Flag);
        assert!(d.others.is_empty());

        // No scan happens at all when the ssh told us where to go.
        let d = resolve(None, Some("/tmp/env.sock".into()), || {
            panic!("must not scan when $BATON_SOCKET is set")
        })
        .unwrap();
        assert_eq!(d.primary, Path::new("/tmp/env.sock"));
        assert_eq!(d.source, Source::Env);
    }

    #[test]
    fn an_empty_env_value_falls_back_to_scanning() {
        let d = resolve(None, Some(OsString::new()), || scanned(&["/tmp/a.sock"])).unwrap();
        assert_eq!(d.primary, Path::new("/tmp/a.sock"));
        assert_eq!(d.source, Source::Scan);
    }

    #[test]
    fn nothing_found_is_an_error_that_names_both_halves() {
        let err = resolve(None, None, Vec::new).unwrap_err().to_string();
        assert!(err.contains("RemoteForward"), "{err}");
        assert!(err.contains("AcceptEnv"), "{err}");
    }

    #[test]
    fn the_tunnel_name_is_the_destination() {
        let hint = |p: &str| target_hint(Path::new(p));
        assert_eq!(hint("/tmp/baton-dev.sock").as_deref(), Some("dev"));
        assert_eq!(hint("/tmp/baton-1.2.3.4.sock").as_deref(), Some("1.2.3.4"));
        // `%n-%C`: the name survives the hash
        assert_eq!(
            hint("/tmp/baton-macmini-9f2e4c1a8b7d6e5f4a3c2b1d0e9f8a7b6c5d4e3f.sock").as_deref(),
            Some("macmini")
        );
        assert_eq!(hint("/tmp/baton.sock"), None);
        assert_eq!(hint("/tmp/other-dev.sock"), None);
    }
}
