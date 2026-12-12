use crate::error::Result;
use anyhow::{Context, bail};
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;
use tokio::process::{Child, Command};

#[cfg(unix)]
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

const MISSING_MESSAGE: &str = "\
cloudflared was not found.

Freeoxide Tunnel uses cloudflared for Cloudflare Quick Tunnels.
Install cloudflared, then try again:

    Linux:   https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
    macOS:   brew install cloudflared
    Windows: winget install Cloudflare.cloudflared";

/// Resolve cloudflared on PATH or bail with the friendly install message.
pub fn ensure_installed() -> Result<PathBuf> {
    match toride_runner::discovery::find_binary("cloudflared") {
        Ok(path) => Ok(path),
        Err(_) => bail!(MISSING_MESSAGE),
    }
}

/// Extract the first Quick Tunnel URL from a line: scans `https://` left to
/// right; the first candidate passing [`is_tunnel_url`] wins (earlier
/// non-tunnel URLs such as doc links are skipped).
pub fn extract_url(text: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find("https://") {
        let start = search_from + rel;
        let rest = &text[start..];
        let url = &rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())];
        let url = url.trim_end_matches(['.', ')', ',', ';', '"', '\'']);
        if is_tunnel_url(url) {
            return Some(url.to_string());
        }
        search_from = start + "https://".len();
    }
    None
}

/// Re-validates a stored `public_url` (user-editable registry.json) before
/// the browser launcher sees it: lowercase `https://`, exactly one lowercase
/// label under `.trycloudflare.com`, visible ASCII with no `\`, `#`, `@`.
pub fn is_tunnel_url(url: &str) -> bool {
    if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['\\', '#', '@']) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let Some(label) = authority.strip_suffix(".trycloudflare.com") else {
        return false;
    };
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Spawn a Quick Tunnel pointing at the local server; stdout/stderr piped —
/// the caller reads them, applies [`extract_url`], tees to tunnel.log.
pub fn spawn(port: u16) -> Result<Child> {
    let cloudflared = ensure_installed()?;

    let mut cmd = Command::new(cloudflared);
    cmd.args([
        "tunnel",
        "--no-autoupdate",
        "--url",
        &format!("http://127.0.0.1:{port}"),
    ])
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());

    // cloudflared deliberately inherits the spawner's process group: the
    // worker's group kill reaches it directly (even if the worker already
    // died), and terminal Ctrl-C reaches it in the foreground. NO setsid().

    #[cfg(target_os = "linux")]
    unsafe {
        // SAFETY: parent_death_signal only issues prctl/getppid syscalls, allocates
        // no heap, and returns Err on failure so exec is refused rather than spawned without it.
        cmd.pre_exec(crate::proc::parent_death_signal);
    }

    let child = cmd
        .spawn()
        .context("failed to spawn cloudflared tunnel process")?;
    Ok(child)
}

/// Shut down + reap an owned cloudflared: Unix SIGTERM → SIGKILL after
/// [`SHUTDOWN_GRACE`]; Windows force-kills the handle. No-op if reaped.
pub async fn shutdown(tunnel_pid: Option<u32>, child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = tunnel_pid {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
        if tokio::time::timeout(SHUTDOWN_GRACE, child.wait())
            .await
            .is_err()
            && let Some(pid) = tunnel_pid
        {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tunnel_pid;
        let _ = child.start_kill();
    }

    let _ = child.wait().await;
}

#[cfg(test)]
mod tests {
    use super::{extract_url, is_tunnel_url};

    #[test]
    fn real_cloudflared_table_line() {
        let line = "...  |  https://random-words.trycloudflare.com  |";
        assert_eq!(
            extract_url(line),
            Some("https://random-words.trycloudflare.com".to_string())
        );
    }

    #[test]
    fn trailing_punctuation_stripped() {
        let line = "url: https://x-y.trycloudflare.com.";
        assert_eq!(
            extract_url(line),
            Some("https://x-y.trycloudflare.com".to_string())
        );
    }

    #[test]
    fn plain_url() {
        let line = "https://x.trycloudflare.com";
        assert_eq!(
            extract_url(line),
            Some("https://x.trycloudflare.com".to_string())
        );
    }

    #[test]
    fn non_tunnel_https_url_ignored() {
        let line = "https://developers.cloudflare.com/cloudflare-one/connections/";
        assert_eq!(extract_url(line), None);
    }

    #[test]
    fn no_url_returns_none() {
        let line = "cloudflared is starting up, please wait";
        assert_eq!(extract_url(line), None);
    }

    #[test]
    fn picks_trycloudflare_among_two_urls() {
        let line = "your tunnel: https://my-tunnel.trycloudflare.com  docs: https://developers.cloudflare.com/";
        assert_eq!(
            extract_url(line),
            Some("https://my-tunnel.trycloudflare.com".to_string())
        );
    }

    #[test]
    fn skips_non_tunnel_url_before_tunnel_url() {
        let line = "docs: https://developers.cloudflare.com/  tunnel: https://real-tunnel.trycloudflare.com";
        assert_eq!(
            extract_url(line),
            Some("https://real-tunnel.trycloudflare.com".to_string())
        );
    }

    #[test]
    fn keeps_path_and_query_in_returned_url() {
        let line = "your tunnel: https://x.trycloudflare.com/foo?bar=1";
        assert_eq!(
            extract_url(line),
            Some("https://x.trycloudflare.com/foo?bar=1".to_string())
        );
    }

    #[test]
    fn uppercase_https_is_rejected() {
        assert_eq!(extract_url("HTTPS://x.trycloudflare.com"), None);
    }

    #[test]
    fn empty_input_returns_none() {
        assert_eq!(extract_url(""), None);
    }

    #[test]
    fn is_tunnel_url_accepts_valid() {
        assert!(is_tunnel_url("https://foo-bar.trycloudflare.com"));
        assert!(is_tunnel_url(
            "https://foo-bar.trycloudflare.com/some/path?x=1"
        ));
    }

    #[test]
    fn is_tunnel_url_rejects_non_https_and_spoofs() {
        assert!(!is_tunnel_url("http://foo.trycloudflare.com"));
        assert!(!is_tunnel_url("ftp://foo.trycloudflare.com"));
        assert!(!is_tunnel_url("https://eviltrycloudflare.com"));
        assert!(!is_tunnel_url("https://foo.trycloudflare.com.evil.example"));
        assert!(!is_tunnel_url("not a url"));
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn extract_url_only_yields_tunnel_urls(
            prefix in "[a-zA-Z0-9 .,|:!?/<>\"'-]{0,40}",
            slug in "[a-z0-9-]{1,30}",
            suffix in "[^\\x00]{0,20}"
        ) {
            let line = format!("{prefix}https://{slug}.trycloudflare.com{suffix}");
            if let Some(url) = extract_url(&line) {
                let rest = url.strip_prefix("https://").unwrap_or("");
                let host = rest.split(['/', '?']).next().unwrap_or("");
                prop_assert!(!host.is_empty() && host.ends_with(".trycloudflare.com"), "bad url: {url}");
                prop_assert!(is_tunnel_url(&url), "returned url failed is_tunnel_url: {url}");
            }
        }

        #[test]
        fn picks_tunnel_when_non_tunnel_follows(
            prefix in "[a-zA-Z0-9 .,|:!?/<>\"'-]{0,20}",
            slug in "[a-z0-9-]{1,30}",
        ) {
            let line = format!(
                "{prefix}https://{slug}.trycloudflare.com see https://developers.cloudflare.com/"
            );
            let expected = format!("https://{slug}.trycloudflare.com");
            let got = extract_url(&line);
            prop_assert_eq!(got.as_deref(), Some(expected.as_str()));
        }
    }

    fn authority_bypass_urls() -> [&'static str; 17] {
        [
            "https://evil.com#.trycloudflare.com",
            "https://evil.com\\.trycloudflare.com",
            "https://.trycloudflare.com",
            "https://evil.com@x.trycloudflare.com",
            "https://x.trycloudflare.com:443@evil.com",
            "https://x.trycloudflare.com:8080",
            "https://a.b.trycloudflare.com",
            "https://X.TryCloudflare.com",
            "https://x.TryCloudflare.com",
            "https://x..trycloudflare.com",
            "https://trycloudflare.com",
            "https://x_y.trycloudflare.com",
            "https://x.trycloudflare.com:443/path",
            "https://x.trycloudflare.com/path#frag",
            "https://x.trycloudflare.com/path@frag",
            "https://x.trycloudflare.com\\path",
            "https://x.trycloudflare.com/päth",
        ]
    }

    #[test]
    fn is_tunnel_url_rejects_authority_bypasses() {
        for url in authority_bypass_urls() {
            assert!(!is_tunnel_url(url), "bypass must be rejected: {url}");
        }
        for url in [
            "https://x.trycloudflare.com/pa th",
            "https://x.trycloudflare.com/pa\tth",
            " https://x.trycloudflare.com",
            "https://x.trycloudflare.com.",
            "HTTPS://x.trycloudflare.com",
        ] {
            assert!(!is_tunnel_url(url), "invalid url must be rejected: {url:?}");
        }
    }

    #[test]
    fn is_tunnel_url_accepts_single_label_tunnel_urls() {
        assert!(is_tunnel_url("https://abc-def-123.trycloudflare.com"));
        assert!(is_tunnel_url(
            "https://abc-def-123.trycloudflare.com/path?x=1"
        ));
        assert!(is_tunnel_url("https://a.trycloudflare.com"));
    }

    #[test]
    fn extract_url_rejects_authority_bypasses() {
        for url in authority_bypass_urls() {
            let line = format!("tunnel: {url} end");
            assert_eq!(extract_url(&line), None, "bypass must yield None: {url}");
        }
    }

    #[test]
    fn extract_url_skips_a_bypass_to_a_genuine_tunnel_url() {
        for url in authority_bypass_urls() {
            let line = format!("bad {url} good https://real-one.trycloudflare.com/path?x=1");
            assert_eq!(
                extract_url(&line).as_deref(),
                Some("https://real-one.trycloudflare.com/path?x=1"),
                "genuine url after bypass {url} must win"
            );
        }
    }
}
