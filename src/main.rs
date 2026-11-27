use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

mod client;
mod config;
mod identity;
mod proto;
mod pty;
mod server;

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
            if !seen.dead.is_empty() {
                println!(
                    "({} dead endpoint(s) skipped: reconnect creates a fresh one)",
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
        Command::Doctor => {
            let cfg = config::Config::load(&config_path)?;
            let socket = cli.socket.clone().unwrap_or_else(|| cfg.socket_path());
            println!("config     {}", config_path.display());
            println!("socket     {}", socket.display());
            println!("audit      {}", cfg.audit_path().display());
            println!(
                "actions    {}",
                cfg.actions.keys().cloned().collect::<Vec<_>>().join(" ")
            );
            let state = match std::os::unix::net::UnixStream::connect(&socket) {
                Ok(_) => "listening",
                Err(_) => "not listening (start `baton serve`)",
            };
            println!("server     {state}");
            match client::info(Some(socket)).await {
                Ok(seen) => {
                    for (_, ready) in seen.alive {
                        println!(
                            "identity   peer_pid={:?} target={:?} host={:?}",
                            ready.peer_pid,
                            ready.target.as_ref().and_then(|t| t.typed.clone()),
                            ready.target.as_ref().and_then(|t| t.host.clone()),
                        );
                        if let Some(note) = &ready.identity_note {
                            println!("           {note}");
                        }
                    }
                }
                Err(e) => println!("identity   {e}"),
            }
            Ok(())
        }
    }
}
