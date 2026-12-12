use crate::backend::{LineVerdict, PreparedTunnel, ResolvedSish, TunnelSpec};
use crate::error::Result;
use anyhow::{Context, bail, ensure};
use std::path::PathBuf;
use tokio::process::Command;

pub const MISSING_MESSAGE: &str = "\
ssh was not found on PATH.

Freeoxide Tunnel uses the OpenSSH client for the sish backend.
Install OpenSSH, then try again:

    Linux:   install your distribution's openssh-client package
    macOS:   brew install openssh
    Windows: install OpenSSH Client (Settings > Optional features)";

/// Resolve the OpenSSH client on PATH or bail with the install hint.
pub fn ensure_installed() -> Result<PathBuf> {
    match toride_runner::discovery::find_binary("ssh") {
        Ok(path) => Ok(path),
        Err(_) => bail!(MISSING_MESSAGE),
    }
}

fn validate_field(value: &str, field: &str) -> Result<()> {
    ensure!(!value.is_empty(), "invalid sish {field}");
    ensure!(!value.starts_with('-'), "invalid sish {field}");
    ensure!(
        !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid sish {field}"
    );
    Ok(())
}

/// Build the ssh argv for one sish tunnel; the `-R` spec is one argv element.
pub fn build_args(profile: &ResolvedSish, local_port: u16) -> Result<Vec<String>> {
    validate_field(&profile.host, "host")?;
    if let Some(user) = profile.user.as_deref() {
        validate_field(user, "user")?;
    }
    if let Some(subdomain) = profile.subdomain.as_deref() {
        validate_field(subdomain, "subdomain")?;
    }
    if let Some(identity_file) = profile.identity_file.as_deref() {
        ensure!(
            !identity_file.trim().is_empty(),
            "invalid sish identity_file"
        );
        ensure!(
            !identity_file.starts_with('-'),
            "invalid sish identity_file"
        );
        ensure!(
            !identity_file.chars().any(|c| c.is_control()),
            "invalid sish identity_file"
        );
    }
    let mut args = vec![
        "-T".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ];
    if let Some(port) = profile.ssh_port {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    if let Some(identity_file) = profile.identity_file.as_deref() {
        args.push("-i".to_string());
        args.push(identity_file.to_string());
    }
    let spec = crate::model::sish_forward_spec(profile.subdomain.as_deref(), local_port);
    args.push(format!("-R{spec}"));
    let target = match profile.user.as_deref() {
        Some(user) => format!("{user}@{}", profile.host),
        None => profile.host.clone(),
    };
    args.push(target);
    Ok(args)
}

/// Spawn the ssh reverse tunnel; readiness arrives via [`observe_line`].
pub fn spawn(profile: &ResolvedSish, spec: &TunnelSpec) -> Result<PreparedTunnel> {
    let ssh = ensure_installed()?;
    let args = build_args(profile, spec.local_port)?;
    let mut cmd = Command::new(ssh);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(target_os = "linux")]
    unsafe {
        // SAFETY: parent_death_signal only issues prctl/getppid syscalls, allocates
        // no heap, and returns Err on failure so exec is refused rather than spawned without it.
        cmd.pre_exec(crate::proc::parent_death_signal);
    }
    let child = cmd.spawn().context("failed to spawn ssh tunnel process")?;
    Ok(PreparedTunnel {
        child,
        ready_url: None,
        pidfile: None,
        cleanup_paths: Vec::new(),
    })
}

/// Match `https://{expected_host}` only at a hostname boundary in the line.
pub fn observe_line(expected_host: &str, line: &str) -> LineVerdict {
    if expected_host.is_empty()
        || expected_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/')
    {
        return LineVerdict::Ignore;
    }
    let needle = format!("https://{expected_host}");
    let mut search_from = 0;
    while let Some(rel) = line[search_from..].find(&needle) {
        let after = search_from + rel + needle.len();
        if after == line.len() {
            return LineVerdict::Ready(format!("https://{expected_host}"));
        }
        let next = line[after..].chars().next().unwrap_or('\0');
        if matches!(next, '/' | ':' | ',' | ')' | '"' | '\'') || next.is_whitespace() {
            return LineVerdict::Ready(format!("https://{expected_host}"));
        }
        search_from = after;
    }
    LineVerdict::Ignore
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ResolvedSish {
        ResolvedSish {
            profile: "home".to_string(),
            host: "sish.example.com".to_string(),
            ssh_port: Some(2222),
            user: Some("alice".to_string()),
            identity_file: Some("/home/alice/.ssh/id_ed25519".to_string()),
            domain: "tunnels.example.com".to_string(),
            allowed_hostnames: Vec::new(),
            subdomain: Some("mysub-42".to_string()),
            hostname: Some("mysub-42.tunnels.example.com".to_string()),
        }
    }

    #[test]
    fn build_args_produces_the_expected_argv() {
        let args = build_args(&profile(), 8080).expect("build args");
        assert_eq!(
            args,
            vec![
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-p",
                "2222",
                "-i",
                "/home/alice/.ssh/id_ed25519",
                "-Rmysub-42:80:127.0.0.1:8080",
                "alice@sish.example.com",
            ]
        );
    }

    #[test]
    fn build_args_omits_optional_port_identity_and_user() {
        let mut p = profile();
        p.ssh_port = None;
        p.identity_file = None;
        p.user = None;
        let args = build_args(&p, 3000).expect("build args");
        assert_eq!(args.last().map(String::as_str), Some("sish.example.com"));
        assert!(!args.iter().any(|a| a == "-p" || a == "-i"));
    }

    #[test]
    fn forward_arg_is_a_single_element_containing_the_spec_verbatim() {
        let args = build_args(&profile(), 8080).expect("build args");
        let spec = crate::model::sish_forward_spec(Some("mysub-42"), 8080);
        assert_eq!(spec, "mysub-42:80:127.0.0.1:8080");
        assert!(spec.contains(":80:127.0.0.1:"));
        assert_ne!(spec, "ssh");
        let forwards: Vec<&String> = args.iter().filter(|a| a.starts_with("-R")).collect();
        assert_eq!(forwards.len(), 1);
        assert_eq!(forwards[0], &format!("-R{spec}"));
    }

    #[test]
    fn forward_spec_without_subdomain_uses_the_bare_remote_port_form() {
        assert_eq!(
            crate::model::sish_forward_spec(None, 8080),
            "80:127.0.0.1:8080"
        );
        assert_eq!(
            crate::model::sish_forward_spec(Some(""), 8080),
            "80:127.0.0.1:8080"
        );
        let mut p = profile();
        p.subdomain = None;
        let args = build_args(&p, 8080).expect("build args");
        assert!(args.iter().any(|a| a == "-R80:127.0.0.1:8080"));
    }

    #[test]
    fn build_args_rejects_option_injection_and_whitespace() {
        let mut p = profile();
        p.host = "-oProxyCommand=evil".to_string();
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.user = Some("-Fconfig".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.subdomain = Some("-evil".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.host = "sish example.com".to_string();
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.user = Some("al ice".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.host = "sish.example.com\n-evil".to_string();
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.host = String::new();
        assert!(build_args(&p, 8080).is_err());
    }

    #[test]
    fn observe_line_matches_the_expected_host_at_a_boundary() {
        let host = "app.example.com";
        assert_eq!(
            observe_line(host, "https://app.example.com"),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line(host, "forwarded https://app.example.com/path now"),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line(host, "url: https://app.example.com:443"),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line(host, "(https://app.example.com)"),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line(host, "\"https://app.example.com\""),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line(host, "see https://app.example.com, done"),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
    }

    #[test]
    fn observe_line_rejects_suffix_spoofs_and_unrelated_hosts() {
        let host = "app.example.com";
        assert_eq!(
            observe_line(host, "https://app.example.com.evil.com"),
            LineVerdict::Ignore
        );
        assert_eq!(
            observe_line(host, "https://app.example.comXYZ"),
            LineVerdict::Ignore
        );
        assert_eq!(
            observe_line(host, "https://other.example.com"),
            LineVerdict::Ignore
        );
        assert_eq!(observe_line(host, "no url here"), LineVerdict::Ignore);
        assert_eq!(observe_line("", "https://"), LineVerdict::Ignore);
    }

    #[test]
    fn observe_line_skips_a_spoof_and_matches_a_later_real_url() {
        assert_eq!(
            observe_line(
                "app.example.com",
                "https://app.example.com.evil.com then https://app.example.com"
            ),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
    }

    #[test]
    fn build_args_accepts_an_identity_file_path_with_spaces() {
        let mut p = profile();
        p.identity_file = Some("C:\\Users\\Jane Doe\\.ssh\\id_ed25519".to_string());
        let args = build_args(&p, 8080).expect("build args with a spaced identity file");
        let flag_positions: Vec<usize> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.as_str() == "-i")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(flag_positions.len(), 1, "{args:?}");
        assert_eq!(
            args[flag_positions[0] + 1],
            "C:\\Users\\Jane Doe\\.ssh\\id_ed25519",
            "{args:?}"
        );
        assert_eq!(
            args.iter()
                .filter(|a| a.as_str() == "C:\\Users\\Jane Doe\\.ssh\\id_ed25519")
                .count(),
            1,
            "{args:?}"
        );
        let mut p = profile();
        p.identity_file = Some("-evil".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.identity_file = Some("/tmp/id\n-ed25519".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.identity_file = Some("/tmp/id\t-ed25519".to_string());
        assert!(build_args(&p, 8080).is_err());
        let mut p = profile();
        p.identity_file = Some(String::new());
        assert!(build_args(&p, 8080).is_err());
    }

    #[test]
    fn build_args_rejects_a_whitespace_only_identity_file() {
        let mut p = profile();
        p.identity_file = Some("   ".to_string());
        assert!(build_args(&p, 8080).is_err());
    }
}
