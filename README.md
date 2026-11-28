# baton

A baton is what you pass to the next runner. Here it is passed from a shell on
a remote machine back to the machine whose screen you are actually looking at.

You are ssh'd into a dev box. You see a URL, a log path, a directory you want
copied down. Today you either copy-paste it into a local terminal, or you build
a per-terminal hack that guesses which ssh process is which (kitty's
`get_connection_data`, tmux prefix tricks, …). `baton` replaces the guessing
with one thing: **the tunnel connection itself is the identity**.

```
[laptop]                                       [dev box]
                                              your shell
~/.ssh/config                                    │
  Host *                             baton run open-url https://…
    RemoteForward /tmp/baton-%C.sock  ───┐       │
                    ↓                    │       │
  ssh client ── TCP ───────────────────► sshd ───┘
      │                                   │
      │  the forward arrives here,        │
      │  opened by our own ssh client     │
      ▼                                   │
  /run/user/1000/baton.sock               │
      ▼                                   │
  baton serve                             │
    ├─ SO_PEERCRED → pid → argv           │
    │     → target, -F, -S, -p            │
    ├─ policy check (tty, timeout)        │
    └─ exec the action's program          │
       2026-01-01 baton[..] open-url from Some("dev") → code=0
```

## What it is not

- Not a shell: only declared actions run, argv is never passed to a shell.
- Not a file transport: file bytes never go through the socket. Actions call
  `rsync`/`scp` themselves, over the connection you already authenticated.
- Not a daemon per call: one connection = one invocation, and the local side is
  a plain listener + a process per call.

## Quick start

### One command: `baton ssh`

With the binary installed on **both** machines and no configuration anywhere
(no `~/.ssh/config` line, no `sshd_config` line, nothing installed on the
remote):

```bash
baton ssh dev                     # a login shell, tunnel already up
baton ssh -p 2222 dev -- make -j4 # ssh's own options, then a remote command
```

Everything after `ssh` is ssh's argv and is passed through untouched; baton's
own options (`--config`, `--socket`) go before the subcommand. For the length of
the session `baton` picks a fresh pair of socket paths, runs a server inside the
`baton ssh` process, and puts the tunnel socket into the remote shell's
environment:

```text
baton ssh -p 2222 dev -- ls -l
  ↓
ssh -p 2222 -o ControlMaster=no -o ControlPath=none -o ExitOnForwardFailure=yes \
    -R /tmp/baton-dev-<token>.sock:$XDG_RUNTIME_DIR/.baton-ssh-<token>.sock \
    dev 'env BATON_SOCKET=/tmp/baton-dev-<token>.sock "$SHELL" -c '\''ls -l'\'''
```

Three things follow from that shape:

- The local server **dies with the session**. Two `baton ssh` to the same host
  never share an endpoint, and the disappearance of one cannot strand the other.
- The forward is ours alone: `ControlMaster=no`/`ControlPath=none` keep a
  `Host *` master from adopting the `-R` (a forward on the master outlives the
  session that asked for it). Those `-o` values and `ExitOnForwardFailure=yes`
  are put first on the command line, so neither `Host *` nor a `-o` on the
  caller's own command line can quietly drop the tunnel.
- `-t` is added only when you asked for an interactive shell, because the remote
  command is what carries `$BATON_SOCKET` and sshd will not allocate a pty for a
  command on its own.

`-f`, `-O`, `-W` and `-s` are refused: `baton ssh` has to stay in the foreground
and run a remote command.

One thing is given up on purpose: these sessions have no ControlMaster, so
`BATON_SSH_CTL` is empty and an action like `rsync` opens its own connection
instead of reusing the authenticated one. Set `-o ControlMaster=yes` yourself if
you want that — and then beware the `-R` outliving this session, because a
forward added to a master belongs to the master.

The remote socket file in `/tmp` is left behind when the session ends (see
[sockets that outlive their session](#sockets-that-outlive-their-session)); a
stale `baton-*.sock` with nothing behind it is skipped, never trusted.

### A long-lived server, and `~/.ssh/config`

Use this when you want one server for every connection to a host, or when you
want the remote shell to learn its endpoint from `SetEnv` instead of from a
wrapper command.

**Local machine** (the one with the screen):

```bash
cargo build --release
install -Dm755 target/release/baton ~/.local/bin/baton

mkdir -p ~/.config/baton/actions
cp baton.example.toml        ~/.config/baton/baton.toml
cp actions/open-url.sh       ~/.config/baton/actions/open-url.sh
chmod +x ~/.config/baton/actions/open-url.sh

baton serve            # leave it running; it prints the socket path
baton doctor           # config, socket, actions, identity — works on either side
```

**Same local machine**, in `~/.ssh/config`:

```conf
Host *
    # The destination must be the exact path `baton serve` printed at startup:
    # Linux has $XDG_RUNTIME_DIR ($XDG_RUNTIME_DIR/baton.sock), macOS does not,
    # so there the default is /tmp/baton-<uid>.sock.
    RemoteForward /tmp/baton-%n-%C.sock /run/user/1000/baton.sock
    StreamLocalBindUnlink yes
```

`%n` is not decoration: an OpenSSH **ControlMaster rewrites its own argv**
(`setproctitle` → `ssh: <ctl> [mux]`), and since every forwarded connection is
opened by the master, `/proc/<pid>/cmdline` no longer contains the destination.
`baton` therefore takes the target from the tunnel socket name and falls back to
the peer argv when there is no master (that path is validated by `ssh -G`).

**Remote machine**: install the binary (or copy it), and optionally
`contrib/baton-remote.sh` as `~/.local/bin/baton-remote`.

```bash
baton run open-url https://ci.example/123     # or: baton-remote open-url …
```

`baton run` finds the tunnel by scanning `$TMPDIR/baton-*.sock` (newest first),
or via `--socket` / `$BATON_SOCKET`. When more than one is visible it says
which one answered and which host its server runs on, instead of guessing
silently — several machines can forward to the same remote host, and their
endpoints are not interchangeable.

### Not guessing at all: `$BATON_SOCKET`

Scanning is a fallback. If the remote sshd has `AcceptEnv BATON_SOCKET` and the
client's `~/.ssh/config` carries the *same* path as an environment variable:

```conf
Host *
    RemoteForward /tmp/baton-%n-%C.sock /run/user/1000/baton.sock
    SetEnv        BATON_SOCKET=/tmp/baton-%n-%C.sock
```

then this session's shell already knows its own endpoint, because sshd put it
there:

```bash
ssh dev 'echo $BATON_SOCKET'      # /tmp/baton-dev-<hash>.sock
```

`SetEnv` and `RemoteForward` expand `%C` identically, so the two paths match by
construction. `--socket` still wins, then `$BATON_SOCKET`, then the scan — and
`baton doctor` prints which of the three produced the path, so a forwarding bug
is one command away from being a wrong path vs. a dropped variable.

`AcceptEnv` is the only server-side requirement, once, as root. It takes name
patterns and is allowed inside `Match`, so grant the exact name to the users who
need it instead of opening `BATON_*`:

```conf
Match User me
    AcceptEnv BATON_SOCKET
```

Two caveats. Over a shared ControlMaster the `SetEnv` value comes from the
master (the first invocation), not from the current one — harmless for `%C`,
fatal for a per-invocation `${VAR}`. And `$BATON_SOCKET` is a *hint*, like the
tunnel name: the server still decides who the peer is from `SO_PEERCRED` and
the ssh client's argv, never from anything the remote side says about itself.

If `baton run` reports *the tunnel is up but nothing behind it answered*, the
`RemoteForward` destination and the server's socket are two different paths:
the remote sshd accepts the connection and then closes it. Compare the
destination in `~/.ssh/config` with the `listening on …` line `baton serve`
prints, and with the `RemoteForward` example it logs right after.

## Sockets that outlive their session

There are two socket files per session and only one of them is ours to remove:

| File | Bound by | Removed by |
| --- | --- | --- |
| local `$XDG_RUNTIME_DIR/.baton-ssh-<token>.sock` | `baton ssh` itself | itself, when ssh exits |
| remote `/tmp/baton-<host>-<token>.sock` | **the remote sshd**, for `-R` | `baton run` / `baton gc` (below) |

`baton serve`'s own listener (`/run/user/1000/baton.sock`, or
`/tmp/baton-<uid>.sock`) is a third file and belongs to whoever bound it, so it
is unlinked on the way out: `SIGINT`/`SIGTERM` are caught, and the `dev`/`ino`
of the file are checked first, so a path another `baton serve` took over in the
meantime keeps its socket. A crash or a `SIGKILL` still leaves the file behind;
the next start detects it (a `connect()` that is refused means nobody listens)
and rebinds, and `baton gc` removes it in the meantime.

Nothing in released OpenSSH deletes the second one: `sshd` closes the listener
but never `unlink`s the path (upstream fixed this in November 2026, `038aa3f3`,
not yet in a release), and `sshd_config`'s `StreamLocalBindUnlink` only removes an
**existing file of the same name before binding** — useless here, because
`baton ssh` picks a fresh token every invocation and so no later session asks for
that path again.

So the file is removed later, by whoever walks past it:

- `baton run` unlinks a scanned endpoint that refuses a connection: the one it
  was skipping (with a note) and, once the call is over, the rest of the scan.
  Only `ECONNREFUSED` counts: a socket that *accepts* and then hangs up is a
  live forward with a dead `baton serve` behind it, and stays. Before unlinking,
  the file's `dev`/`ino` are compared again, so a session that rebound the path
  in the meantime (the normal `%C` takeover) keeps its socket. Paths named by
  `--socket` or `$BATON_SOCKET` are never touched.
- `baton gc` does the same over all of `$TMPDIR` at once, plus the hidden
  `.baton-ssh-*.sock` local ends that a killed `baton ssh` could not remove.
  `baton ssh` also runs that local half on startup.

Pruning by whoever walks past is the only approach that covers the cases an
exit handler cannot: a crash, a `SIGKILL`, a dropped link, a laptop that never
woke up. Hosts you never revisit still get cleaned by `systemd-tmpfiles` (it
skips live unix sockets and ages out the rest) or by the reboot that clears
`/tmp`.

The `%C` mode from `contrib/ssh_config.snippet` accumulates nothing in the first
place: its path is stable, so `StreamLocalBindUnlink yes` has the next session
reuse the name, and the leftover is replaced rather than added to.

## How a call is decided

| Layer | Who decides |
| --- | --- |
| Which actions exist | the local `baton.toml` |
| Which tty the program gets | `tty = never \| auto \| require` in the action, vetoed/forced by policy over the client's request |
| Which machine the request came from | the server, from the ssh client's argv — **never** from the client |
| Timeout, cleanup | the action's `timeout`, then `SIGTERM`/`SIGKILL` to the whole process group |

## Env handed to every action

Parsed from the peer ssh client's argv and `ssh -G`:

| Var | Example | Meaning |
| --- | --- | --- |
| `BATON_ACTION` | `open-url` | action name |
| `BATON_TARGET` | `dev` | destination **as typed** on the ssh command line |
| `BATON_HOST` / `BATON_PORT` / `BATON_USER` | `10.0.0.5` / `22` / `me` | resolved via `ssh -G` |
| `BATON_PROXY_JUMP` | `jump1` | resolved `ProxyJump`, if any |
| `BATON_SSH_CFG` | `/run/user/1000/herdr/ssh/config` | `-F` from the client's argv |
| `BATON_SSH_CTL` | `/run/user/1000/herdr/ctl` | `-S` (live ControlMaster socket) |
| `BATON_SSH_PORT` | `2222` | `-p` from the client's argv |
| `BATON_PEER_PID` | `4711` | pid of the ssh client that owns the tunnel |

So an action can move data without any extra handshake — this is the whole
point of parsing the ssh argv:

```bash
# actions/rsync.sh  (sketch)
exec rsync -a --info=progress2 \
    -e "ssh -F ${BATON_SSH_CFG:?} -S ${BATON_SSH_CTL:?} -p ${BATON_SSH_PORT:?}" \
    "${BATON_TARGET}:$1" "$2"
```

`-S` reuses the authenticated master: one crypto layer, no new login, and
`rsync`s delta/partial/metadata behaviour comes for free.

## Action config

```toml
[actions.open-url]
program = "~/.config/baton/actions/open-url.sh"   # absolute after ~ expansion
tty     = "never"                                  # never | auto | require
timeout = "30s"                                    # 30s / 5m / 1h / 2h30m
```

Anything that needs a window detaches itself (`setsid … & exit 0`) instead of
asking baton for a "local UI mode": a transport should not know about windows.

## Version skew

Both sides must run the **same build** (`baton --version` on each). Frames use
named msgpack with every field defaulted, so a peer that merely predates a new
field keeps working; a peer from before the named encoding cannot be read at
all, and then the server answers with `Error{code:"hello_format"}` and the
client says so instead of reporting a bare "early eof".

## Protocol (v1)

Length-prefixed msgpack frames over a unix socket; one invocation per
connection. See `src/proto.rs`.

```
C→S  Hello { proto, action, args, want_tty, cols, rows, term }
S→C  Ready { proto, tty, pid, peer_pid, server_host, target{…}, actions }
C→S  Cancel                     (client got SIGINT, or gave up)
S→C  Stdout{bytes} / Stderr{bytes}      raw, unbuffered, no UTF-8 checks
S→C  Exit { code | signal }
S→C  Error { code, message }    unknown_action | needs_tty | proto | …
```

`Stdout`/`Stderr` are separate frames so `2>/dev/null`, `$(…)` and `&&` behave
exactly like they would with `ssh`. Exit status is `code`, or `128+signal`.

Action name `__info` answers identity only (used by `baton list` / `doctor`).

## Status

Working: pipes streaming, separated streams, exit codes, timeouts with process
group cleanup, client-side cancel, per-connection ssh identity (`SO_PEERCRED` +
`/proc/<pid>/cmdline` + `ssh -G`), audit log, `list`/`doctor`/`gc`, `ssh` (one command
that sets up both ends, needs no config on either side), and **pty actions**:
the server allocates a pty (80x24 when the client has no terminal), the child
gets it as a controlling terminal, keys travel as bytes, `SIGWINCH` becomes a
`Resize` frame, and the client restores its own termios on the way out.

Not yet: per-argument
validation (v0.1 trusts the remote side), `Event` push, connection multiplexing,
macOS argv reading (`KERN_PROCARGS2`), Windows.

The trust model in v0.1: **the remote side is trusted** — it can call any
configured action with any argv, and the action decides what is safe. If you
ever run this towards a host you do not fully control, add per-action argument
validation before anything else.

## Exit codes

| Code | Meaning |
| --- | --- |
| whatever the action returns | normal |
| 64 | action needs a tty, client has none |
| 65 | unknown action |
| 65/66/67 | (client) bad argv / no socket / protocol or server refusal |
| 124 | the action timed out and its process group was taken down |
| 128+n | action killed by signal n |
