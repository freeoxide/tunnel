use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::model::TunnelBackendKind;

/// Backend selection shared by the start-family commands.
#[derive(Debug, Clone, Default, Args)]
pub struct BackendArgs {
    /// Tunnel backend to use (default: the config default, else cloudflare-quick).
    #[arg(long, value_name = "BACKEND")]
    pub backend: Option<TunnelBackendKind>,

    /// Config profile to resolve for the selected backend.
    #[arg(long)]
    pub profile: Option<String>,

    /// Public hostname for backends that claim one.
    #[arg(long)]
    pub hostname: Option<String>,

    /// Subdomain label for backends that allocate one.
    #[arg(long)]
    pub subdomain: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum TunnelCommand {
    /// Delete the remote tunnel backing a Cloudflare named service.
    Delete {
        /// Service target: numeric ID or name.
        target: String,
    },
}

/// Freeoxide Tunnel — expose local and static services through temporary tunnels.
#[derive(Debug, Parser)]
#[command(
    name = "ft",
    version,
    about = "Freeoxide Tunnel — expose local and static services through temporary tunnels"
)]
pub struct Cli {
    /// Optional subcommand. When omitted, the positional `dir` is used to run
    /// the implicit START command (`ft <dir>`).
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Directory to expose when no subcommand is given (the implicit START). A
    /// first token matching no known subcommand falls through here (`ft ./site`
    /// works); a dir named like a subcommand needs `./` (`ft ./proxy`).
    pub dir: Option<PathBuf>,

    /// Explicit service name. Defaults to a generated, unique name.
    #[arg(long)]
    pub name: Option<String>,

    /// Local port to bind on. Defaults to a free, allocated port.
    #[arg(long)]
    pub port: Option<u16>,

    /// Run in the foreground instead of spawning a detached worker.
    #[arg(long, short)]
    pub foreground: bool,

    /// Answer "yes" to the sensitive-directory confirmation prompt
    /// (e.g. when publishing `$HOME` or `/`). Non-interactive runs that target
    /// a sensitive directory must pass this or they will refuse to start.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Serve a single-page app: unmatched paths fall back to the root `index.html`
    /// (dotfiles still denied, symlink confinement unchanged).
    #[arg(long)]
    pub spa: bool,

    /// Send permissive CORS headers (`Access-Control-Allow-Origin: *`, methods
    /// GET/HEAD/OPTIONS) on this static origin. Preflight gets 405 without
    /// `--token` (401 unauthenticated with it); browsers must use `?token=`.
    #[arg(long)]
    pub cors: bool,

    /// Require this secret on every static-origin request — `Authorization: Bearer`
    /// or `?token=`, constant-time; else 401 before the tree can be probed. Chosen
    /// by you, shown by `ft detail`; also read from `FT_TOKEN` (argv wins; no `ps`).
    #[arg(long, value_name = "SECRET", env = "FT_TOKEN", hide_env_values = true)]
    pub token: Option<String>,

    #[command(flatten)]
    pub backend: BackendArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List all known services.
    #[command(alias = "ps")]
    Ls,

    /// Show detailed information about a single service.
    #[command(alias = "inspect")]
    Detail {
        /// Service target: numeric ID or name.
        target: String,
    },

    /// Diagnose tunnel health: `cloudflared` on PATH, workers alive, live origins
    /// accepting connections. Read-only — remediations print as hints, never
    /// execute; exits 0 whenever it ran.
    Doctor,

    /// Stop a running service and remove it from the registry.
    #[command(alias = "stop")]
    Kill {
        /// Service target: numeric ID or name.
        target: String,
    },

    /// Print or follow the logs for a service.
    Logs {
        /// Service target: numeric ID or name.
        target: String,

        /// Follow the log output (tail -f style).
        #[arg(long, short)]
        follow: bool,
    },

    /// Open the public URL of a service in the default browser.
    Open {
        /// Service target: numeric ID or name.
        target: String,
    },

    /// Remove stale services whose worker process is no longer running.
    #[command(alias = "gc")]
    Prune,

    /// Attach a tunnel to a local server that is already running: front
    /// `PORT` with a cloudflared Quick Tunnel; `ft` starts no server of its
    /// own here.
    Proxy {
        /// Local port the existing server listens on (1-65535). The port is
        /// the service's identity in the registry; `ft` never binds it.
        #[arg(value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,

        /// Explicit service name. Defaults to `proxy-<port>` (made unique).
        #[arg(long)]
        name: Option<String>,

        /// Run in the foreground instead of spawning a detached worker.
        #[arg(long, short)]
        foreground: bool,

        #[command(flatten)]
        backend: BackendArgs,
    },

    /// Run a command (e.g. a dev server) and expose it through a tunnel: spawn it,
    /// wait for it to accept on `PORT`, then front it with cloudflared — nothing
    /// ft-owned in between. `ft kill` tears down both; `PORT` is exported to it.
    Run {
        /// Local port the command must end up listening on (1-65535).
        /// REQUIRED and explicit: `ft` never guesses which port a dev server
        /// picked. Also exported to the command's environment as `PORT`.
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,

        /// Explicit service name. Defaults to `run-<port>` (made unique).
        #[arg(long)]
        name: Option<String>,

        /// Run in the foreground instead of spawning a detached worker.
        #[arg(long, short)]
        foreground: bool,

        /// The command to run, after `--` (e.g.
        /// `ft run --port 3000 -- npm start`). Everything after `--` is the
        /// command and its arguments, verbatim.
        #[command(flatten)]
        backend: BackendArgs,

        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },

    /// Run a webhook receiver/inspector: ft's own origin records every request
    /// (method, path, query, headers, size-capped body) to a bounded per-service
    /// store (`--keep`, default 200), answers 200; view via `GET /__inspect[.json]`.
    Hook {
        /// Local port for ft's own hook origin (1-65535). Defaults to a free,
        /// allocated port.
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,

        /// Explicit service name. Defaults to `hook-<port>` (made unique).
        #[arg(long)]
        name: Option<String>,

        /// Run in the foreground instead of spawning a detached worker.
        #[arg(long, short)]
        foreground: bool,

        /// Keep the newest N recorded requests (1-1000, default 200). Older
        /// records are dropped on every append so the store stays bounded.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=1000))]
        keep: Option<u16>,

        #[command(flatten)]
        backend: BackendArgs,
    },

    /// Run an upload receiver ("drop bucket") into `DIR`: POST/PUT a RAW body named
    /// by the path or `?filename=` (multipart stored as-is). Uploads REQUIRE the
    /// token; GET is public. Caps: `--max-size` (413), 1 GiB store (507); no overwrites.
    Drop {
        /// Directory uploads are stored in. Must already exist; sensitive directories
        /// (/, $HOME, /etc, ...) are refused — uploads WRITE into it through the public
        /// tunnel — and only ONE drop service may target it.
        #[arg(value_name = "DIR")]
        dir: PathBuf,

        /// Local port for ft's own drop origin (1-65535). Defaults to a free,
        /// allocated port.
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,

        /// Explicit service name. Defaults to `drop-<port>` (made unique).
        #[arg(long)]
        name: Option<String>,

        /// Run in the foreground instead of spawning a detached worker.
        #[arg(long, short)]
        foreground: bool,

        /// Access token REQUIRED for every upload (Bearer or `?token=`, constant-time).
        /// When omitted: crypto-random, PRINTED ONCE, stored in the private state dir,
        /// shown by `ft detail`. GET needs none. Also `FT_TOKEN` (argv wins; no `ps`).
        #[arg(long, value_name = "SECRET", env = "FT_TOKEN", hide_env_values = true)]
        token: Option<String>,

        /// Per-upload size cap in bytes, 1..=1073741824 (default 67108864 =
        /// 64 MiB). Oversized uploads are rejected with 413; the total-store
        /// cap is a fixed 1 GiB (507).
        #[arg(
            long,
            value_name = "BYTES",
            value_parser = clap::value_parser!(u64).range(1..=crate::server::drop_server::MAX_TOTAL_STORE)
        )]
        max_size: Option<u64>,

        #[command(flatten)]
        backend: BackendArgs,
    },

    /// Manage remote tunnels backing named services.
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommand,
    },

    /// Remove every dangling service — stale entries AND live tunnels whose
    /// local origin port is dead (double-probed ~750 ms apart; foreground services are
    /// never killed). Takes no arguments; exits 0 whenever it ran.
    #[command(alias = "clean")]
    Sanitize,

    /// Internal: detached worker process spawned by START.
    #[command(hide = true)]
    RunWorker {
        /// Numeric ID allocated by the registry.
        #[arg(long)]
        id: u64,
        /// Service name.
        #[arg(long)]
        name: String,
        /// Absolute directory being served.
        #[arg(long)]
        dir: PathBuf,
        /// Local port to bind on.
        #[arg(long)]
        port: u16,
        /// The user's command child, for a Run worker: everything the spawn
        /// path placed after `--`, verbatim. Empty for static and proxy
        /// workers, which spawn no command.
        #[arg(last = true, required = false, value_name = "COMMAND")]
        command: Vec<OsString>,
        /// Retention for a Hook worker: keep the newest N recorded requests.
        /// `None` for every other kind. Runtime configuration carried in the
        /// worker's argv (like the command tail), not registry state.
        #[arg(long)]
        keep: Option<u16>,
        /// Per-upload size cap for a Drop worker (`--max-size`); `None` for every
        /// other kind. The access token does NOT ride the argv (`ps`-visible) — the
        /// worker reads it from the service's private token file.
        #[arg(long)]
        max_size: Option<u64>,
    },
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{Cli, Command};
    use clap::Parser as _;

    static FT_TOKEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn parse(args: &[&str]) -> std::result::Result<Cli, clap::Error> {
        let _guard = FT_TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the test binary's only env mutation, and every clap parse
        // the tests execute runs under this same lock.
        unsafe { std::env::remove_var("FT_TOKEN") };
        Cli::try_parse_from(std::iter::once("ft").chain(args.iter().copied()))
    }

    #[test]
    fn proxy_minimal_positional_port() {
        let cli = parse(&["proxy", "3000"]).expect("`ft proxy 3000` must parse");
        match cli.command {
            Some(Command::Proxy {
                port,
                name,
                foreground,
                backend: _,
            }) => {
                assert_eq!(port, 3000);
                assert_eq!(name, None);
                assert!(!foreground);
            }
            other => panic!("expected Proxy, got {other:?}"),
        }
    }

    #[test]
    fn proxy_name_and_foreground_flags() {
        let cli = parse(&["proxy", "3000", "--name", "api", "--foreground"])
            .expect("`ft proxy 3000 --name api --foreground` must parse");
        match cli.command {
            Some(Command::Proxy {
                port,
                name,
                foreground,
                backend: _,
            }) => {
                assert_eq!(port, 3000);
                assert_eq!(name.as_deref(), Some("api"));
                assert!(foreground);
            }
            other => panic!("expected Proxy, got {other:?}"),
        }
    }

    #[test]
    fn proxy_rejects_port_zero() {
        assert!(parse(&["proxy", "0"]).is_err(), "port 0 must be rejected");
    }

    #[test]
    fn proxy_requires_an_in_range_port() {
        assert!(parse(&["proxy"]).is_err(), "the port is required");
        assert!(
            parse(&["proxy", "70000"]).is_err(),
            "ports beyond u16 must be rejected"
        );
        assert!(
            parse(&["proxy", "http"]).is_err(),
            "non-numeric ports must be rejected"
        );
    }

    #[test]
    fn doctor_parses_with_no_arguments() {
        let cli = parse(&["doctor"]).expect("`ft doctor` must parse");
        assert!(matches!(cli.command, Some(Command::Doctor)));
    }

    #[test]
    fn doctor_rejects_any_arguments_or_flags() {
        assert!(parse(&["doctor", "--anything"]).is_err(), "no flags exist");
        assert!(parse(&["doctor", "extra"]).is_err(), "no arguments exist");
    }

    #[test]
    fn sanitize_parses_with_no_arguments() {
        let cli = parse(&["sanitize"]).expect("`ft sanitize` must parse");
        assert!(matches!(cli.command, Some(Command::Sanitize)));
    }

    #[test]
    fn clean_is_an_alias_for_sanitize() {
        let cli = parse(&["clean"]).expect("`ft clean` must parse");
        assert!(matches!(cli.command, Some(Command::Sanitize)));
    }

    #[test]
    fn sanitize_rejects_any_arguments_or_flags() {
        assert!(
            parse(&["sanitize", "--anything"]).is_err(),
            "no flags exist"
        );
        assert!(parse(&["sanitize", "extra"]).is_err(), "no arguments exist");
    }

    #[test]
    fn run_minimal_form_after_the_separator() {
        let cli = parse(&["run", "--port", "3000", "--", "npm", "start"])
            .expect("`ft run --port 3000 -- npm start` must parse");
        match cli.command {
            Some(Command::Run {
                port,
                name,
                foreground,
                backend: _,
                command,
            }) => {
                assert_eq!(port, 3000);
                assert_eq!(name, None);
                assert!(!foreground);
                assert_eq!(
                    command,
                    vec![OsString::from("npm"), OsString::from("start")]
                );
            }
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn run_name_foreground_and_command_flags() {
        let cli = parse(&[
            "run",
            "--port",
            "5173",
            "--name",
            "web",
            "--foreground",
            "--",
            "npm",
            "run",
            "dev",
            "--verbose",
        ])
        .expect("`ft run` with flags and a flag-looking command arg must parse");
        match cli.command {
            Some(Command::Run {
                port,
                name,
                foreground,
                backend: _,
                command,
            }) => {
                assert_eq!(port, 5173);
                assert_eq!(name.as_deref(), Some("web"));
                assert!(foreground);
                assert_eq!(
                    command,
                    vec![
                        OsString::from("npm"),
                        OsString::from("run"),
                        OsString::from("dev"),
                        OsString::from("--verbose"),
                    ]
                );
            }
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn run_rejects_port_zero_and_out_of_range() {
        assert!(
            parse(&["run", "--port", "0", "--", "x"]).is_err(),
            "port 0 must be rejected"
        );
        assert!(
            parse(&["run", "--port", "70000", "--", "x"]).is_err(),
            "ports beyond u16 must be rejected"
        );
    }

    #[test]
    fn run_requires_the_separator_and_a_command() {
        // A port without a `--` tail parses to an EMPTY command (clap keeps
        // `last = true` optional) — the refusal is owned by cmd::run at runtime.
        assert!(parse(&["run"]).is_err(), "missing port and command");
        match parse(&["run", "--port", "3000"])
            .expect("port-only must parse")
            .command
        {
            Some(Command::Run { command, .. }) => {
                assert!(command.is_empty(), "no `--` tail means an empty command");
            }
            other => panic!("expected Run, got {other:?}"),
        }
        assert!(
            parse(&["run", "--port", "3000", "npm", "start"]).is_err(),
            "a command before `--` is not accepted"
        );
    }

    #[test]
    fn run_worker_command_is_optional_and_verbatim() {
        let cli = parse(&[
            "run-worker",
            "--id",
            "7",
            "--name",
            "blog",
            "--dir",
            "/srv/blog",
            "--port",
            "8000",
        ])
        .expect("the historical run-worker argv shape must keep parsing");
        match cli.command {
            Some(Command::RunWorker { command, .. }) => assert!(command.is_empty()),
            other => panic!("expected RunWorker, got {other:?}"),
        }

        let cli = parse(&[
            "run-worker",
            "--id",
            "9",
            "--name",
            "dev",
            "--dir",
            "/ft-proxy-has-no-directory",
            "--port",
            "3000",
            "--",
            "npm",
            "run",
            "dev",
        ])
        .expect("a run-worker argv carrying a command must parse");
        match cli.command {
            Some(Command::RunWorker { command, .. }) => assert_eq!(
                command,
                vec![
                    OsString::from("npm"),
                    OsString::from("run"),
                    OsString::from("dev")
                ]
            ),
            other => panic!("expected RunWorker, got {other:?}"),
        }
    }

    #[test]
    fn hook_minimal_form_defaults_everything() {
        let cli = parse(&["hook"]).expect("`ft hook` must parse");
        match cli.command {
            Some(Command::Hook {
                port,
                name,
                foreground,
                backend: _,
                keep,
            }) => {
                assert_eq!(port, None);
                assert_eq!(name, None);
                assert!(!foreground);
                assert_eq!(keep, None);
            }
            other => panic!("expected Hook, got {other:?}"),
        }
    }

    #[test]
    fn hook_flags_parse_and_reject_out_of_range_values() {
        let cli = parse(&[
            "hook",
            "--port",
            "9000",
            "--name",
            "gh",
            "--foreground",
            "--keep",
            "50",
        ])
        .expect("`ft hook` with all flags must parse");
        match cli.command {
            Some(Command::Hook {
                port,
                name,
                foreground,
                backend: _,
                keep,
            }) => {
                assert_eq!(port, Some(9000));
                assert_eq!(name.as_deref(), Some("gh"));
                assert!(foreground);
                assert_eq!(keep, Some(50));
            }
            other => panic!("expected Hook, got {other:?}"),
        }

        assert!(
            parse(&["hook", "--port", "0"]).is_err(),
            "port 0 must be rejected"
        );
        assert!(
            parse(&["hook", "--port", "70000"]).is_err(),
            "ports beyond u16 must be rejected"
        );
        assert!(
            parse(&["hook", "--keep", "0"]).is_err(),
            "keep 0 must be rejected"
        );
        assert!(
            parse(&["hook", "--keep", "1001"]).is_err(),
            "keep beyond the documented 1000 cap must be rejected"
        );
    }

    #[test]
    fn run_worker_keep_flag_is_optional() {
        let cli = parse(&[
            "run-worker",
            "--id",
            "3",
            "--name",
            "gh",
            "--dir",
            "/ft-proxy-has-no-directory",
            "--port",
            "9000",
        ])
        .expect("the historical run-worker argv shape must keep parsing");
        match cli.command {
            Some(Command::RunWorker { keep, .. }) => assert_eq!(keep, None),
            other => panic!("expected RunWorker, got {other:?}"),
        }

        let cli = parse(&[
            "run-worker",
            "--id",
            "4",
            "--name",
            "gh",
            "--dir",
            "/ft-proxy-has-no-directory",
            "--port",
            "9001",
            "--keep",
            "7",
        ])
        .expect("a run-worker argv carrying --keep must parse");
        match cli.command {
            Some(Command::RunWorker { keep, .. }) => assert_eq!(keep, Some(7)),
            other => panic!("expected RunWorker, got {other:?}"),
        }
    }

    #[test]
    fn drop_minimal_form_is_just_the_directory() {
        let cli = parse(&["drop", "inbox"]).expect("`ft drop inbox` must parse");
        match cli.command {
            Some(Command::Drop {
                dir,
                port,
                name,
                foreground,
                backend: _,
                token,
                max_size,
            }) => {
                assert_eq!(dir, PathBuf::from("inbox"));
                assert_eq!(port, None);
                assert_eq!(name, None);
                assert!(!foreground);
                assert_eq!(token, None);
                assert_eq!(max_size, None);
            }
            other => panic!("expected Drop, got {other:?}"),
        }
    }

    #[test]
    fn drop_flags_parse_and_reject_out_of_range_values() {
        let cli = parse(&[
            "drop",
            "/srv/inbox",
            "--port",
            "9000",
            "--name",
            "share",
            "--foreground",
            "--token",
            "sekrit",
            "--max-size",
            "1048576",
        ])
        .expect("`ft drop` with all flags must parse");
        match cli.command {
            Some(Command::Drop {
                dir,
                port,
                name,
                foreground,
                backend: _,
                token,
                max_size,
            }) => {
                assert_eq!(dir, PathBuf::from("/srv/inbox"));
                assert_eq!(port, Some(9000));
                assert_eq!(name.as_deref(), Some("share"));
                assert!(foreground);
                assert_eq!(token.as_deref(), Some("sekrit"));
                assert_eq!(max_size, Some(1048576));
            }
            other => panic!("expected Drop, got {other:?}"),
        }

        assert!(
            parse(&["drop", "inbox", "--port", "0"]).is_err(),
            "port 0 must be rejected"
        );
        assert!(
            parse(&["drop", "inbox", "--port", "70000"]).is_err(),
            "ports beyond u16 must be rejected"
        );
        assert!(
            parse(&["drop", "inbox", "--max-size", "0"]).is_err(),
            "a zero cap must be rejected"
        );
        assert!(
            parse(&["drop", "inbox", "--max-size", "1073741825"]).is_err(),
            "a cap beyond the 1 GiB total-store bound must be rejected"
        );
    }

    #[test]
    fn run_worker_max_size_flag_is_optional() {
        let cli = parse(&[
            "run-worker",
            "--id",
            "3",
            "--name",
            "share",
            "--dir",
            "/srv/inbox",
            "--port",
            "9000",
        ])
        .expect("the historical run-worker argv shape must keep parsing");
        match cli.command {
            Some(Command::RunWorker { max_size, .. }) => assert_eq!(max_size, None),
            other => panic!("expected RunWorker, got {other:?}"),
        }

        let cli = parse(&[
            "run-worker",
            "--id",
            "4",
            "--name",
            "share",
            "--dir",
            "/srv/inbox",
            "--port",
            "9001",
            "--max-size",
            "4096",
        ])
        .expect("a run-worker argv carrying --max-size must parse");
        match cli.command {
            Some(Command::RunWorker { max_size, .. }) => assert_eq!(max_size, Some(4096)),
            other => panic!("expected RunWorker, got {other:?}"),
        }
    }

    #[test]
    fn implicit_start_still_reaches_the_positional_dir() {
        let cli = parse(&["./site"]).expect("`ft ./site` must parse");
        assert!(cli.command.is_none());
        assert_eq!(cli.dir, Some(PathBuf::from("./site")));
    }

    #[test]
    fn static_origin_flags_parse_on_the_implicit_start() {
        let cli = parse(&["--spa", "--cors", "--token", "sekrit", "./site"])
            .expect("`ft --spa --cors --token s ./site` must parse");
        assert!(cli.command.is_none());
        assert_eq!(cli.dir, Some(PathBuf::from("./site")));
        assert!(cli.spa && cli.cors);
        assert_eq!(cli.token.as_deref(), Some("sekrit"));

        let cli = parse(&["./site", "--spa"]).expect("flags after the positional must parse too");
        assert!(cli.command.is_none());
        assert!(cli.spa);
        assert!(!cli.cors);
        assert_eq!(cli.token, None);

        let cli = parse(&["./site"]).expect("`ft ./site` must keep parsing");
        assert!(!cli.spa && !cli.cors && cli.token.is_none());
    }

    #[test]
    fn proxy_takes_no_static_origin_flags() {
        for flag in [["--spa"].as_slice(), &["--cors"], &["--token", "sekrit"]] {
            let mut args = vec!["proxy", "3000"];
            args.extend_from_slice(flag);
            assert!(
                parse(&args).is_err(),
                "`ft {}` must not parse: proxy takes no static-origin flags",
                args.join(" ")
            );
        }
        for args in [
            vec!["hook", "--spa"],
            vec!["drop", "inbox", "--cors"],
            vec!["run", "--port", "3000", "--token", "s", "--", "x"],
        ] {
            assert!(
                parse(&args).is_err(),
                "`ft {}` must not parse: static-origin flags are START-only",
                args.join(" ")
            );
        }
    }
    #[test]
    fn backend_flags_parse_on_proxy_and_implicit_start() {
        let cli = parse(&[
            "proxy",
            "3000",
            "--backend",
            "sish",
            "--profile",
            "home",
            "--subdomain",
            "api",
        ])
        .expect("proxy backend flags must parse");
        match cli.command {
            Some(Command::Proxy { backend, .. }) => {
                assert_eq!(backend.backend, Some(crate::model::TunnelBackendKind::Sish));
                assert_eq!(backend.profile.as_deref(), Some("home"));
                assert_eq!(backend.subdomain.as_deref(), Some("api"));
                assert_eq!(backend.hostname, None);
            }
            other => panic!("expected Proxy, got {other:?}"),
        }
        let cli = parse(&[
            "--backend",
            "frp",
            "--profile",
            "frd",
            "--hostname",
            "go.example.com",
            "./site",
        ])
        .expect("top-level backend flags must parse");
        assert!(cli.command.is_none());
        assert_eq!(
            cli.backend.backend,
            Some(crate::model::TunnelBackendKind::Frp)
        );
        assert_eq!(cli.backend.hostname.as_deref(), Some("go.example.com"));
    }

    #[test]
    fn backend_flags_parse_on_run_hook_and_drop() {
        let cli = parse(&[
            "run",
            "--port",
            "3000",
            "--backend",
            "cloudflare-named",
            "--profile",
            "work",
            "--",
            "npm",
            "start",
        ])
        .expect("run backend flags must parse");
        assert!(
            matches!(cli.command, Some(Command::Run { backend, .. }) if backend.profile.as_deref() == Some("work"))
        );
        let cli = parse(&["hook", "--backend", "sish", "--profile", "home"])
            .expect("hook backend flags must parse");
        assert!(
            matches!(cli.command, Some(Command::Hook { backend, .. }) if backend.backend == Some(crate::model::TunnelBackendKind::Sish))
        );
        let cli = parse(&[
            "drop",
            "inbox",
            "--backend",
            "frp",
            "--hostname",
            "go.example.com",
        ])
        .expect("drop backend flags must parse");
        assert!(
            matches!(cli.command, Some(Command::Drop { backend, .. }) if backend.hostname.as_deref() == Some("go.example.com"))
        );
    }

    #[test]
    fn tunnel_delete_parses() {
        let cli = parse(&["tunnel", "delete", "my-svc"]).expect("tunnel delete must parse");
        match cli.command {
            Some(Command::Tunnel {
                action: super::TunnelCommand::Delete { target },
            }) => assert_eq!(target, "my-svc"),
            other => panic!("expected Tunnel Delete, got {other:?}"),
        }
    }

    #[test]
    fn unknown_backend_value_is_rejected() {
        assert!(parse(&["proxy", "3000", "--backend", "bogus"]).is_err());
    }
}
