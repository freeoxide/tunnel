pub mod detail;
pub mod doctor;
pub mod drop;
pub mod hook;
pub mod kill;
pub mod list;
pub mod logs;
pub mod open;
pub mod proxy;
pub mod prune;
pub mod run;
pub mod sanitize;
pub mod start;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::cli::{Cli, Command};

/// Poll cadence while a parent waits for a worker to publish the public URL.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Upper bound on how long a parent waits for the tunnel URL — generous
/// (30 s) because dev servers boot slowly.
pub(crate) const POLL_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

fn reject_misplaced_start_flags(cli: &Cli) -> Result<()> {
    if cli.command.is_none() {
        return Ok(());
    }
    let mut misplaced = Vec::new();
    if cli.name.is_some() {
        misplaced.push("--name");
    }
    if cli.foreground {
        misplaced.push("--foreground");
    }
    if cli.port.is_some() {
        misplaced.push("--port");
    }
    if cli.yes {
        misplaced.push("--yes");
    }
    if cli.spa {
        misplaced.push("--spa");
    }
    if cli.cors {
        misplaced.push("--cors");
    }
    if misplaced.is_empty() {
        return Ok(());
    }
    bail!(
        "misplaced flag(s) {} before a subcommand are ignored by it; place \
         them after the subcommand (e.g. `ft proxy 3000 --name foo`)",
        misplaced.join(", ")
    )
}

/// Dispatch the parsed CLI; `None` falls through to the implicit START (dir
/// defaults to `.`).
pub async fn run(cli: Cli) -> Result<()> {
    reject_misplaced_start_flags(&cli)?;
    if matches!(
        cli.command,
        Some(
            Command::Ls
                | Command::Detail { .. }
                | Command::Doctor
                | Command::Kill { .. }
                | Command::Logs { .. }
                | Command::Open { .. }
                | Command::Prune
                | Command::Sanitize
        )
    ) {
        crate::output::reset_sigpipe();
    }
    match cli.command {
        Some(Command::Ls) => list::run().await,
        Some(Command::Detail { target }) => detail::run(target).await,
        Some(Command::Doctor) => doctor::run().await,
        Some(Command::Kill { target }) => kill::run(target).await,
        Some(Command::Logs { target, follow }) => logs::run(target, follow).await,
        Some(Command::Open { target }) => open::run(target).await,
        Some(Command::Prune) => prune::run().await,
        Some(Command::Proxy {
            port,
            name,
            foreground,
        }) => proxy::run(port, name, foreground).await,
        Some(Command::Run {
            port,
            name,
            foreground,
            command,
        }) => run::run(port, name, foreground, &command).await,
        Some(Command::Hook {
            port,
            name,
            foreground,
            keep,
        }) => hook::run(port, name, foreground, keep).await,
        Some(Command::Drop {
            dir,
            port,
            name,
            foreground,
            token,
            max_size,
        }) => drop::run(dir, port, name, foreground, token, max_size).await,
        Some(Command::Sanitize) => sanitize::run().await,
        Some(Command::RunWorker {
            id,
            name,
            dir,
            port,
            command,
            keep,
            max_size,
        }) => crate::worker::run(id, name, dir, port, command, keep, max_size).await,
        None => {
            let dir: PathBuf = cli.dir.unwrap_or_else(|| PathBuf::from("."));
            let static_flags = crate::model::StaticFlags {
                spa: cli.spa,
                cors: cli.cors,
                token: cli.token,
            };
            start::run(
                Some(dir),
                cli.name,
                cli.port,
                cli.foreground,
                cli.yes,
                static_flags,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("ft").chain(args.iter().copied())).expect("parse")
    }

    #[test]
    fn misplaced_name_before_a_subcommand_is_rejected() {
        let cli = parse(&["--name", "foo", "proxy", "3000"]);
        let err = reject_misplaced_start_flags(&cli)
            .expect_err("`ft --name foo proxy 3000` must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("--name"),
            "message must name --name: {message}"
        );
        assert!(
            message.contains("after the subcommand"),
            "message must name the fix: {message}"
        );
    }

    #[test]
    fn misplaced_foreground_before_a_subcommand_is_rejected() {
        let cli = parse(&["-f", "proxy", "3000"]);
        let err =
            reject_misplaced_start_flags(&cli).expect_err("`ft -f proxy 3000` must be rejected");
        assert!(
            err.to_string().contains("--foreground"),
            "message must name --foreground: {err}"
        );
    }

    #[test]
    fn normal_subcommands_pass_the_guard() {
        for args in [
            vec!["proxy", "3000"],
            vec!["proxy", "3000", "--name", "api", "--foreground"],
            vec!["ls"],
        ] {
            let cli = parse(&args);
            assert!(
                reject_misplaced_start_flags(&cli).is_ok(),
                "`ft {}` must pass the guard",
                args.join(" ")
            );
        }
    }

    #[test]
    fn env_sourced_token_does_not_trip_the_guard() {
        let mut cli = parse(&["proxy", "3000"]);
        cli.token = Some("sekrit".to_string());
        assert!(
            reject_misplaced_start_flags(&cli).is_ok(),
            "an FT_TOKEN-sourced token must not trip the guard"
        );
    }
}
