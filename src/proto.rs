//! Wire protocol: length-prefixed msgpack frames over a unix socket.
//!
//! One connection carries exactly one invocation (`Hello` … `Ready` … streams …
//! `Exit`). A future version can multiplex by adding an id to every frame; the
//! framing already allows it.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Bumped whenever a frame's meaning changes incompatibly.
pub const PROTO: u32 = 1;

/// Largest frame we will read; a peer that sends more is broken, not busy.
const MAX_FRAME: u32 = 8 * 1024 * 1024;

/// client → server
#[derive(Debug, Serialize, Deserialize)]
pub enum C2S {
    Hello(Hello),
    /// Stop the running action (client got SIGINT, or gave up waiting).
    Cancel,
    /// Keystrokes for a pty action.
    Stdin(#[serde(default)] Vec<u8>),
    /// The client's terminal changed size; the kernel sends SIGWINCH for us.
    Resize {
        #[serde(default)]
        cols: u16,
        #[serde(default)]
        rows: u16,
    },
}

/// server → client
#[derive(Debug, Serialize, Deserialize)]
pub enum S2C {
    /// Sent before any output: the accepted action, its tty decision, and who
    /// the server thinks it is talking to.
    Ready(Ready),
    Stdout(#[serde(default)] Vec<u8>),
    Stderr(#[serde(default)] Vec<u8>),
    /// A pty merges stdout and stderr, so a tty action has one stream.
    Pty(#[serde(default)] Vec<u8>),
    Exit(Exit),
    Error(ErrMsg),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    #[serde(default)]
    pub proto: u32,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// The client asks; the server decides (see `TtyPolicy`).
    #[serde(default)]
    pub want_tty: bool,
    #[serde(default)]
    pub cols: u16,
    #[serde(default)]
    pub rows: u16,
    #[serde(default)]
    pub term: Option<String>,
    /// The destination this client believes it is behind, lifted from the
    /// tunnel socket name (`/tmp/baton-<name>-<%C>.sock`). The server treats it
    /// as a hint: it prefers what it can prove from the peer process.
    ///
    /// Added after 0.1.0: `default` + named encoding keep an older peer working.
    #[serde(default)]
    pub target_hint: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Ready {
    #[serde(default)]
    pub proto: u32,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub peer_pid: Option<i32>,
    #[serde(default)]
    pub server_host: Option<String>,
    #[serde(default)]
    pub target: Option<Target>,
    /// Action names this server will accept, for `baton list` and completion.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Echo of the action being answered (`__info` for identity queries).
    #[serde(default)]
    pub request: String,
    /// Set when the identity is empty or partial, and why.
    #[serde(default)]
    pub identity_note: Option<String>,
}

/// How the server reached the local machine: parsed from the ssh client's
/// argv, plus what `ssh -G` says that argv resolves to.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Target {
    /// The destination as typed on the command line (`dev`, `1.2.3.4`).
    #[serde(default)]
    pub typed: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub control_path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Exit {
    #[serde(default)]
    pub code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    /// The server killed the process group because the action timed out.
    #[serde(default)]
    pub timed_out: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrMsg {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body =
        rmp_serde::to_vec_named(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_FRAME as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await
}

pub async fn read_frame<R, T>(r: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len);
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad frame length",
        ));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    rmp_serde::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_through_msgpack() {
        let hello = C2S::Hello(Hello {
            proto: PROTO,
            action: "open-url".into(),
            args: vec!["https://x".into()],
            want_tty: false,
            cols: 80,
            rows: 24,
            term: Some("xterm-256color".into()),
            target_hint: Some("dev".into()),
        });
        let body = rmp_serde::to_vec(&hello).unwrap();
        let back: C2S = rmp_serde::from_slice(&body).unwrap();
        match back {
            C2S::Hello(h) => {
                assert_eq!(h.action, "open-url");
                assert_eq!(h.args, vec!["https://x".to_string()]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn a_hello_from_an_older_build_still_parses() {
        // Named encoding + `serde(default)` means a peer that predates
        // `target_hint` is understood instead of crashing the connection.
        let partial = rmp_serde::to_vec_named(&serde_json::json!({
            "proto": PROTO,
            "action": "open-url",
            "args": [],
            "want_tty": false,
            "cols": 80,
            "rows": 24,
            "term": null
        }))
        .unwrap();
        let hello: Hello = rmp_serde::from_slice(&partial).unwrap();
        assert_eq!(hello.action, "open-url");
        assert_eq!(hello.target_hint, None, "a missing field defaults");
    }

    #[test]
    fn server_messages_round_trip() {
        let msg = S2C::Ready(Ready {
            proto: PROTO,
            tty: false,
            pid: Some(7),
            peer_pid: Some(8),
            server_host: Some("h".into()),
            target: Some(Target {
                typed: Some("dev".into()),
                ..Default::default()
            }),
            actions: vec!["open-url".into()],
            request: "open-url".into(),
            identity_note: None,
        });
        let body = rmp_serde::to_vec(&msg).unwrap();
        let back: S2C = rmp_serde::from_slice(&body).unwrap();
        assert!(matches!(back, S2C::Ready(r) if r.actions.len() == 1));
    }
}
