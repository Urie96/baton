use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

mod client;
mod config;
mod identity;
mod proto;
mod pty;
mod server;
mod ssh;

#[derive(Parser)]
#[command(
    name = "baton",
    version,
    about = "Pass a command from a remote shell to local allow-listed actions"
)]
struct Cli {
    /// Path to baton.toml. Defaults to $XDG_CONFIG_HOME/baton/baton.toml.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Unix socket to use. Defaults to the config, then $BATON_SOCKET, then the
    /// tunnels visible in $TMPDIR.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Listen on the unix socket and run actions on request (local machine).
    Serve,

    /// Ask the server to run one action (remote machine).
    Run(RunArgs),

    /// List the baton sockets this machine can see, and who each is talking to.
    List,

    /// Print the resolved config, socket state, and this connection's identity.
    Doctor,

    /// Remove tunnel sockets that nothing is listening on.
    ///
    /// A socket file outlives the session that made it: released sshd versions
    /// never unlink their `-R` listeners, and the path of `baton ssh` carries a
    /// fresh token every time, so no later session will ever reuse it. `baton
    /// run` removes such a file when it walks past one; this is the explicit
    /// version, and it also clears the local ends left by killed `baton ssh`
    /// processes.
    Gc,

    /// ssh to a host with the tunnel already set up (one command, both ends).
    ///
    /// Everything after `ssh` is ssh's own argv, passed through verbatim; the
    /// baton options go before the subcommand:
    ///   baton ssh -p 2222 dev               # interactive shell
    ///   baton ssh dev -- ls -l              # one remote command
    ///   baton --config /tmp/x.toml ssh dev  # a different action set
    Ssh(SshArgs),
}

#[derive(Args)]
struct SshArgs {
    /// ssh's arguments: options, host, and at most one remote command.
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "SSH_ARGS"
    )]
    args: Vec<OsString>,
}

#[derive(Args)]
struct RunArgs {
    /// Action name, as declared in baton.toml.
    action: String,

    /// Arguments for the action's program.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,

    /// Force a pty request (the server policy still decides).
    #[arg(long, conflicts_with = "no_tty")]
    tty: bool,

    /// Never request a pty.
    #[arg(long)]
    no_tty: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(config::config_path);

    match cli.command {
        Command::Serve => {
            let cfg = config::Config::load(&config_path)?;
            let socket = cli.socket.clone().unwrap_or_else(|| cfg.socket_path());
            server::Server {
                config_path,
                socket,
            }
            .run()
            .await
        }
        Command::Run(args) => {
            let tty = match (args.tty, args.no_tty) {
                (true, _) => Some(true),
                (_, true) => Some(false),
                _ => None,
            };
            let code = client::run(client::Run {
                action: args.action,
                args: args.args,
                socket: cli.socket,
                tty,
            })
            .await?;
            std::process::exit(code);
        }
        Command::List => {
            let seen = client::info(cli.socket).await?;
            if seen.is_empty() {
                println!("no baton sockets found");
                return Ok(());
            }
            // A fixed path is worth saying out loud: it explains why only one
            // endpoint was contacted even though several machines may be
            // forwarding to this host.
            if let Some(source) = seen.source.filter(|s| *s != client::Source::Scan) {
                println!("socket     fixed by {}", source.label());
            }
            if !seen.dead.is_empty() {
                println!(
                    "({} dead endpoint(s) skipped — `baton gc` removes them)",
                    seen.dead.len()
                );
            }
            for (path, ready) in seen.alive {
                let target = ready.target.unwrap_or_default();
                println!(
                    "{}  ← {}@{}:{}  on {}",
                    path.display(),
                    target.user.clone().unwrap_or_else(|| "?".into()),
                    target.host.clone().unwrap_or_else(|| "?".into()),
                    target
                        .port
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "?".into()),
                    ready.server_host.as_deref().unwrap_or("?"),
                );
                println!(
                    "    via {:?}, {} actions: {}",
                    target.typed,
                    ready.actions.len(),
                    ready.actions.join(" ")
                );
                if let Some(note) = &ready.identity_note {
                    println!("    identity: {note}");
                }
            }
            Ok(())
        }
        Command::Doctor => doctor(config_path, cli.socket).await,
        Command::Gc => {
            let mut removed = client::gc();
            removed.extend(ssh::gc());
            for path in &removed {
                println!("removed    {}", path.display());
            }
            match removed.len() {
                0 => println!("nothing to remove"),
                n => println!("{n} stale socket(s) removed"),
            }
            Ok(())
        }
        Command::Ssh(args) => {
            let code = ssh::run(args.args, config_path, cli.socket).await?;
            std::process::exit(code);
        }
    }
}

/// `baton doctor` has to be useful on both sides of the tunnel: on the machine
/// with the screen (it has a `baton.toml` and a `baton serve`) and on the
/// machine whose shell calls `baton run` (it has neither — only a socket that
/// its own ssh created). The `env` line is the one that answers "did SetEnv and
/// AcceptEnv actually take effect on this connection?".
async fn doctor(config_path: PathBuf, socket_flag: Option<PathBuf>) -> Result<()> {
    let env = std::env::var_os("BATON_SOCKET");
    match &env {
        Some(value) if !value.is_empty() => {
            println!("env        BATON_SOCKET={}", PathBuf::from(value).display())
        }
        Some(_) => println!(
            "env        BATON_SOCKET set but empty \
             (sshd without `AcceptEnv BATON_SOCKET` drops the request)"
        ),
        None => println!(
            "env        BATON_SOCKET unset \
             (`SetEnv BATON_SOCKET=…` in ~/.ssh/config, plus `AcceptEnv BATON_SOCKET`)"
        ),
    }

    let cfg = config::Config::load(&config_path)?;
    // The config is what `serve` reads; the client never touches it. So its
    // presence is also how we tell which side of the tunnel we are on.
    let local = config_path.exists();
    let serve = socket_flag.clone().unwrap_or_else(|| cfg.socket_path());

    if local {
        println!("config     {}", config_path.display());
        let state = match std::os::unix::net::UnixStream::connect(&serve) {
            Ok(_) => "listening",
            Err(_) => "not listening (start `baton serve`)",
        };
        println!("serve      {}  {state}", serve.display());
        println!("audit      {}", cfg.audit_path().display());
        println!(
            "actions    {}",
            cfg.actions.keys().cloned().collect::<Vec<_>>().join(" ")
        );
        match client::info(Some(serve)).await {
            Ok(seen) => print_identity(&seen),
            Err(e) => println!("identity   {e}"),
        }
        return Ok(());
    }

    // The remote side: name the socket and where its path came from, because
    // that is exactly what makes several forwarding machines unambiguous.
    match client::info(socket_flag).await {
        Ok(seen) => {
            let source = seen.source.map(|s| s.label()).unwrap_or("nowhere");
            for (path, _) in &seen.alive {
                println!("socket     {}  from {source}", path.display());
            }
            for path in &seen.dead {
                println!(
                    "socket     {}  from {source}  (dead: nothing answered; `baton gc` removes it)",
                    path.display()
                );
            }
            print_identity(&seen);
            if seen.source == Some(client::Source::Scan) && !seen.is_empty() {
                println!(
                    "note       chosen by newest mtime, not by this ssh connection; \
                     `SetEnv BATON_SOCKET` removes the guess"
                );
            }
        }
        Err(e) => println!("socket     {e}"),
    }
    Ok(())
}

fn print_identity(seen: &client::Found) {
    for (_, ready) in &seen.alive {
        println!(
            "identity   peer_pid={:?} target={:?} host={:?} on {}",
            ready.peer_pid,
            ready.target.as_ref().and_then(|t| t.typed.clone()),
            ready.target.as_ref().and_then(|t| t.host.clone()),
            ready.server_host.as_deref().unwrap_or("?"),
        );
        if let Some(note) = &ready.identity_note {
            println!("           {note}");
        }
    }
}
