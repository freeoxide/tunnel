use crate::error::Result;
use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

pub(crate) const DEFAULT_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

pub(crate) trait HttpTransport: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        api_token: &str,
        body: Option<&Value>,
    ) -> Result<HttpResponse>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub body: String,
}

pub(crate) struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub(crate) fn new() -> Self {
        Self {
            agent: crate::backend::cloudflare_agent(),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for UreqTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        api_token: &str,
        body: Option<&Value>,
    ) -> Result<HttpResponse> {
        let auth = format!("Bearer {api_token}");
        let send = |resp: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>| {
            let mut resp = resp.map_err(|e| {
                anyhow::anyhow!(
                    "Cloudflare API request {method} {url} failed: {}",
                    sanitize(&e.to_string(), &[api_token])
                )
            })?;
            let status = resp.status().as_u16();
            let text = resp
                .body_mut()
                .with_config()
                .limit(2 * 1024 * 1024)
                .read_to_string()
                .map_err(|e| {
                    anyhow::anyhow!(
                        "Cloudflare API request {method} {url} failed: {}",
                        sanitize(&e.to_string(), &[api_token])
                    )
                })?;
            Ok::<HttpResponse, anyhow::Error>(HttpResponse { status, body: text })
        };
        match (method, body) {
            ("GET", _) => send(
                self.agent
                    .get(url)
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .call(),
            ),
            ("DELETE", _) => send(
                self.agent
                    .delete(url)
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .call(),
            ),
            ("POST", Some(body)) => {
                let text = serde_json::to_string(body)
                    .context("serializing Cloudflare API request body")?;
                send(
                    self.agent
                        .post(url)
                        .header("Authorization", &auth)
                        .header("Content-Type", "application/json")
                        .send(text.as_str()),
                )
            }
            ("PUT", Some(body)) => {
                let text = serde_json::to_string(body)
                    .context("serializing Cloudflare API request body")?;
                send(
                    self.agent
                        .put(url)
                        .header("Authorization", &auth)
                        .header("Content-Type", "application/json")
                        .send(text.as_str()),
                )
            }
            _ => bail!("unsupported Cloudflare API request {method} {url}"),
        }
    }
}

fn deserialize_cf_code<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct CfApiError {
    #[serde(default, deserialize_with = "deserialize_cf_code")]
    pub code: i64,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(bound(deserialize = "T: serde::de::DeserializeOwned"))]
pub(crate) struct CfResponse<T> {
    pub success: bool,
    #[serde(default)]
    pub errors: Vec<CfApiError>,
    #[serde(default)]
    pub result: Option<T>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BootstrapOutput {
    pub tunnel_id: String,
    pub tunnel_token: String,
    pub dns_record_id: Option<String>,
}

impl std::fmt::Debug for BootstrapOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapOutput")
            .field("tunnel_id", &self.tunnel_id)
            .field("tunnel_token", &"[REDACTED]")
            .field("dns_record_id", &self.dns_record_id)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct CreateTunnelResult {
    id: String,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DnsRecordResult {
    id: String,
}

#[derive(Debug, Deserialize)]
struct DnsListRecord {
    id: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(rename = "type", default)]
    r#type: String,
    #[serde(default)]
    proxied: bool,
}

pub fn api_token_from_env(env_name: &str) -> Result<String> {
    match std::env::var(env_name) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => bail!(
            "Cloudflare API token is not set; set {env_name} to an API token with Cloudflare Tunnel and Zone DNS edit permissions"
        ),
    }
}

fn normalize_base(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_API_BASE_URL.to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_loopback_http_authority(authority: &str) -> bool {
    for host in ["127.0.0.1", "localhost", "[::1]"] {
        if authority == host {
            return true;
        }
        if let Some(port) = authority
            .strip_prefix(host)
            .and_then(|rest| rest.strip_prefix(':'))
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
        {
            return true;
        }
    }
    false
}

fn ensure_api_base_url_allowed(base_url: &str) -> Result<()> {
    ensure!(
        base_url.bytes().all(|b| b.is_ascii_graphic()) && !base_url.contains(['@', '?', '#', '\\']),
        "Cloudflare API base URL '{base_url}' is invalid; it must use https:// without '@', '?', '#', '\\', whitespace, control or non-ASCII characters"
    );
    if let Some(rest) = base_url.strip_prefix("https://") {
        ensure!(
            !rest.is_empty(),
            "Cloudflare API base URL must not be empty"
        );
        return Ok(());
    }
    if let Some(rest) = base_url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        ensure!(
            is_loopback_http_authority(authority),
            "Cloudflare API base URL '{base_url}' must use https://; plain http:// is only allowed for loopback hosts"
        );
        return Ok(());
    }
    bail!("Cloudflare API base URL '{base_url}' must use https://")
}

fn endpoint(base_url: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn sanitize(message: &str, secrets: &[&str]) -> String {
    let mut out = message.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[redacted]");
        }
    }
    out
}

fn cf_error_message(errors: &[CfApiError], status: u16, secrets: &[&str]) -> String {
    if errors.is_empty() {
        return format!("Cloudflare API error (HTTP {status})");
    }
    let parts: Vec<String> = errors
        .iter()
        .map(|e| {
            let message = sanitize(&e.message, secrets);
            if e.code != 0 {
                format!("code {}: {message}", e.code)
            } else {
                message
            }
        })
        .collect();
    format!("Cloudflare API error (HTTP {status}): {}", parts.join("; "))
}

fn decode<T>(resp: &HttpResponse) -> Result<CfResponse<T>>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_str::<CfResponse<T>>(&resp.body).with_context(|| {
        format!(
            "Cloudflare API returned an unparseable response (HTTP {})",
            resp.status
        )
    })
}

fn ensure_success(resp: &HttpResponse, secrets: &[&str]) -> Result<()> {
    if resp.status < 400 && resp.body.trim().is_empty() {
        return Ok(());
    }
    let decoded = decode::<Value>(resp);
    match decoded {
        Ok(env) => {
            if !env.success || resp.status >= 400 {
                bail!("{}", cf_error_message(&env.errors, resp.status, secrets));
            }
            Ok(())
        }
        Err(e) => {
            if resp.status >= 400 {
                bail!("{}", cf_error_message(&[], resp.status, secrets));
            }
            Err(e)
        }
    }
}

fn require_result<T>(resp: &HttpResponse, secrets: &[&str]) -> Result<T>
where
    T: serde::de::DeserializeOwned,
{
    let env = decode::<T>(resp)?;
    if !env.success || resp.status >= 400 {
        bail!("{}", cf_error_message(&env.errors, resp.status, secrets));
    }
    env.result.ok_or_else(|| {
        anyhow::anyhow!(
            "Cloudflare API response is missing its result (HTTP {})",
            resp.status
        )
    })
}

fn errors_of(resp: &HttpResponse) -> Vec<CfApiError> {
    serde_json::from_str::<CfResponse<Value>>(&resp.body)
        .map(|env| env.errors)
        .unwrap_or_default()
}

fn is_already_exists(errors: &[CfApiError]) -> bool {
    errors.iter().any(|e| {
        e.code == 81053
            || e.code == 81057
            || e.message.to_ascii_lowercase().contains("already exists")
    })
}

fn with_rollback(
    transport: &dyn HttpTransport,
    base: &str,
    api_token: &str,
    account_id: &str,
    tunnel_id: &str,
    secrets: &[&str],
    original: anyhow::Error,
) -> anyhow::Error {
    match delete_tunnel(
        transport, base, api_token, account_id, None, None, tunnel_id,
    ) {
        Ok(()) => original,
        Err(rollback_err) => {
            let original_text = sanitize(&format!("{original:#}"), secrets);
            let rollback_text = sanitize(&format!("{rollback_err:#}"), secrets);
            anyhow::anyhow!(
                "{original_text} (rollback failed for tunnel {tunnel_id}: {rollback_text}; delete it manually)"
            )
        }
    }
}

fn delete_dns_record_by_id(
    transport: &dyn HttpTransport,
    base: &str,
    api_token: &str,
    zone_id: &str,
    dns_record_id: &str,
    secrets: &[&str],
) -> Result<()> {
    let url = endpoint(
        base,
        &format!("zones/{zone_id}/dns_records/{dns_record_id}"),
    );
    let resp = transport.request("DELETE", &url, api_token, None)?;
    if resp.status == 404 {
        return Ok(());
    }
    ensure_success(&resp, secrets)
}

#[allow(clippy::too_many_arguments)]
fn with_dns_rollback(
    transport: &dyn HttpTransport,
    base: &str,
    api_token: &str,
    account_id: &str,
    zone_id: &str,
    hostname: &str,
    tunnel_id: &str,
    secrets: &[&str],
    dns_record_ids: Option<&[String]>,
    original: anyhow::Error,
) -> anyhow::Error {
    let target = format!("{tunnel_id}.cfargotunnel.com");
    let mut failures: Vec<String> = Vec::new();
    let ids_to_delete: Vec<String> = match dns_record_ids {
        Some(ids) => ids.to_vec(),
        None => {
            let list_url = endpoint(
                base,
                &format!("zones/{zone_id}/dns_records?type=CNAME&name={hostname}"),
            );
            let list_result = transport
                .request("GET", &list_url, api_token, None)
                .and_then(|resp| require_result::<Vec<DnsListRecord>>(&resp, secrets));
            match list_result {
                Ok(records) => records
                    .iter()
                    .filter(|record| {
                        record.r#type.eq_ignore_ascii_case("CNAME")
                            && record.content.as_deref().is_some_and(|content| {
                                content
                                    .trim()
                                    .trim_end_matches('.')
                                    .eq_ignore_ascii_case(&target)
                            })
                    })
                    .map(|record| record.id.clone())
                    .collect(),
                Err(e) => {
                    failures.push(format!(
                        "could not list DNS records for {hostname} pointing at {target}: {}",
                        sanitize(&format!("{e:#}"), secrets)
                    ));
                    Vec::new()
                }
            }
        }
    };
    for dns_record_id in &ids_to_delete {
        if let Err(e) =
            delete_dns_record_by_id(transport, base, api_token, zone_id, dns_record_id, secrets)
        {
            failures.push(format!(
                "could not delete DNS record {dns_record_id} for {hostname} pointing at {target}: {}",
                sanitize(&format!("{e:#}"), secrets)
            ));
        }
    }
    if let Err(e) = delete_tunnel(
        transport, base, api_token, account_id, None, None, tunnel_id,
    ) {
        failures.push(format!(
            "could not delete tunnel {tunnel_id}: {}",
            sanitize(&format!("{e:#}"), secrets)
        ));
    }
    let original_text = sanitize(&format!("{original:#}"), secrets);
    if failures.is_empty() {
        if ids_to_delete.is_empty() {
            anyhow::anyhow!("{original_text} (rolled back tunnel {tunnel_id})")
        } else {
            anyhow::anyhow!(
                "{original_text} (rolled back the DNS step for {hostname} and tunnel {tunnel_id})"
            )
        }
    } else {
        anyhow::anyhow!(
            "{original_text} (rollback failed for tunnel {tunnel_id}: {}; a DNS record pointing at {target} and/or the tunnel may have been left behind; delete it manually)",
            failures.join("; ")
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub fn bootstrap_tunnel(
    transport: &dyn HttpTransport,
    base_url: &str,
    api_token: &str,
    account_id: &str,
    zone_id: &str,
    tunnel_name: &str,
    hostname: &str,
    local_port: u16,
) -> Result<BootstrapOutput> {
    let base = normalize_base(base_url);
    ensure_api_base_url_allowed(&base)?;
    let api_secrets = [api_token];
    let create_url = endpoint(&base, &format!("accounts/{account_id}/cfd_tunnel"));
    let create_body = json!({
        "name": tunnel_name,
        "config_src": "cloudflare",
    });
    let create_resp = transport.request("POST", &create_url, api_token, Some(&create_body))?;
    let created = require_result::<CreateTunnelResult>(&create_resp, &api_secrets)?;
    let tunnel_id = created.id.trim().to_string();
    ensure!(
        !tunnel_id.is_empty(),
        "Cloudflare API returned a tunnel without an id"
    );

    let token_result: Result<String> = (|| {
        if let Some(token) = created.token.as_deref() {
            let token = token.trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
        let token_url = endpoint(
            &base,
            &format!("accounts/{account_id}/cfd_tunnel/{tunnel_id}/token"),
        );
        let resp = transport.request("GET", &token_url, api_token, None)?;
        let token = require_result::<String>(&resp, &api_secrets)?;
        let token = token.trim().to_string();
        ensure!(
            !token.is_empty(),
            "Cloudflare API returned an empty tunnel token"
        );
        Ok(token)
    })();
    let tunnel_token = match token_result {
        Ok(token) => token,
        Err(e) => {
            return Err(with_rollback(
                transport,
                &base,
                api_token,
                account_id,
                &tunnel_id,
                &[api_token],
                e,
            ));
        }
    };

    let secrets: [&str; 2] = [api_token, tunnel_token.as_str()];

    let config_url = endpoint(
        &base,
        &format!("accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations"),
    );
    let config_body = json!({
        "config": {
            "ingress": [
                {"hostname": hostname, "service": format!("http://127.0.0.1:{local_port}")},
                {"service": "http_status:404"},
            ]
        }
    });
    let config_result = transport
        .request("PUT", &config_url, api_token, Some(&config_body))
        .and_then(|resp| ensure_success(&resp, &secrets));
    if let Err(e) = config_result {
        return Err(with_rollback(
            transport, &base, api_token, account_id, &tunnel_id, &secrets, e,
        ));
    }

    let target = format!("{tunnel_id}.cfargotunnel.com");
    let dns_url = endpoint(&base, &format!("zones/{zone_id}/dns_records"));
    let dns_body = json!({
        "type": "CNAME",
        "name": hostname,
        "content": target,
        "proxied": true,
    });
    let dns_resp = match transport.request("POST", &dns_url, api_token, Some(&dns_body)) {
        Ok(resp) => resp,
        Err(e) => {
            return Err(with_dns_rollback(
                transport, &base, api_token, account_id, zone_id, hostname, &tunnel_id, &secrets,
                None, e,
            ));
        }
    };
    let dns_ok = dns_resp.status < 400
        && serde_json::from_str::<CfResponse<Value>>(&dns_resp.body)
            .map(|env| env.success)
            .unwrap_or(false);
    if dns_ok {
        match require_result::<DnsRecordResult>(&dns_resp, &secrets) {
            Ok(record) if !record.id.trim().is_empty() => {
                return Ok(BootstrapOutput {
                    tunnel_id,
                    tunnel_token,
                    dns_record_id: Some(record.id),
                });
            }
            Ok(_) => {
                let e = anyhow::anyhow!("Cloudflare API returned a DNS record without an id");
                return Err(with_dns_rollback(
                    transport, &base, api_token, account_id, zone_id, hostname, &tunnel_id,
                    &secrets, None, e,
                ));
            }
            Err(e) => {
                return Err(with_dns_rollback(
                    transport, &base, api_token, account_id, zone_id, hostname, &tunnel_id,
                    &secrets, None, e,
                ));
            }
        }
    }

    let dns_errors = errors_of(&dns_resp);
    if is_already_exists(&dns_errors) {
        let list_url = endpoint(
            &base,
            &format!("zones/{zone_id}/dns_records?type=CNAME&name={hostname}"),
        );
        let list_result = transport
            .request("GET", &list_url, api_token, None)
            .and_then(|resp| require_result::<Vec<DnsListRecord>>(&resp, &secrets));
        match list_result {
            Ok(records) => {
                let content_matches = |r: &DnsListRecord| {
                    r.content
                        .as_deref()
                        .map(|c| c.trim().trim_end_matches('.').eq_ignore_ascii_case(&target))
                        .unwrap_or(false)
                };
                if let Some(record) = records.iter().find(|r| {
                    r.r#type.eq_ignore_ascii_case("CNAME") && content_matches(r) && r.proxied
                }) {
                    return Ok(BootstrapOutput {
                        tunnel_id,
                        tunnel_token,
                        dns_record_id: Some(record.id.clone()),
                    });
                }
                if records.iter().any(|r| {
                    r.r#type.eq_ignore_ascii_case("CNAME") && content_matches(r) && !r.proxied
                }) {
                    let e = anyhow::anyhow!(
                        "hostname '{hostname}' DNS record points at {target} but is not proxied; refusing to publish a DNS-only record"
                    );
                    let matching_ids: Vec<String> = records
                        .iter()
                        .filter(|r| r.r#type.eq_ignore_ascii_case("CNAME") && content_matches(r))
                        .map(|r| r.id.clone())
                        .collect();
                    return Err(with_dns_rollback(
                        transport,
                        &base,
                        api_token,
                        account_id,
                        zone_id,
                        hostname,
                        &tunnel_id,
                        &secrets,
                        Some(&matching_ids),
                        e,
                    ));
                }
                let e = anyhow::anyhow!(
                    "hostname '{hostname}' is already pointed at another target, not {target}"
                );
                return Err(with_dns_rollback(
                    transport,
                    &base,
                    api_token,
                    account_id,
                    zone_id,
                    hostname,
                    &tunnel_id,
                    &secrets,
                    Some(&[]),
                    e,
                ));
            }
            Err(e) => {
                return Err(with_dns_rollback(
                    transport, &base, api_token, account_id, zone_id, hostname, &tunnel_id,
                    &secrets, None, e,
                ));
            }
        }
    }

    let e = anyhow::anyhow!(
        "{}",
        cf_error_message(&dns_errors, dns_resp.status, &secrets)
    );
    Err(with_dns_rollback(
        transport, &base, api_token, account_id, zone_id, hostname, &tunnel_id, &secrets, None, e,
    ))
}

pub fn delete_tunnel(
    transport: &dyn HttpTransport,
    base_url: &str,
    api_token: &str,
    account_id: &str,
    zone_id: Option<&str>,
    dns_record_id: Option<&str>,
    tunnel_id: &str,
) -> Result<()> {
    let base = normalize_base(base_url);
    ensure_api_base_url_allowed(&base)?;
    let secrets = [api_token];
    if let (Some(zone_id), Some(dns_record_id)) = (zone_id, dns_record_id) {
        let url = endpoint(
            &base,
            &format!("zones/{zone_id}/dns_records/{dns_record_id}"),
        );
        let resp = transport.request("DELETE", &url, api_token, None)?;
        if resp.status != 404 {
            ensure_success(&resp, &secrets)?;
        }
    }
    let url = endpoint(
        &base,
        &format!("accounts/{account_id}/cfd_tunnel/{tunnel_id}"),
    );
    let resp = transport.request("DELETE", &url, api_token, None)?;
    if resp.status == 404 {
        return Ok(());
    }
    ensure_success(&resp, &secrets)
}

pub async fn bootstrap_tunnel_async(
    base_url: String,
    api_token: String,
    account_id: String,
    zone_id: String,
    tunnel_name: String,
    hostname: String,
    local_port: u16,
) -> Result<BootstrapOutput> {
    tokio::task::spawn_blocking(move || {
        let transport = UreqTransport::new();
        bootstrap_tunnel(
            &transport,
            &base_url,
            &api_token,
            &account_id,
            &zone_id,
            &tunnel_name,
            &hostname,
            local_port,
        )
    })
    .await
    .context("joining the Cloudflare bootstrap task")?
}

pub async fn delete_tunnel_async(
    base_url: String,
    api_token: String,
    account_id: String,
    zone_id: Option<String>,
    dns_record_id: Option<String>,
    tunnel_id: String,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let transport = UreqTransport::new();
        delete_tunnel(
            &transport,
            &base_url,
            &api_token,
            &account_id,
            zone_id.as_deref(),
            dns_record_id.as_deref(),
            &tunnel_id,
        )
    })
    .await
    .context("joining the Cloudflare delete task")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        url: String,
        body: Option<Value>,
    }

    struct MockTransport {
        queue: Mutex<VecDeque<std::result::Result<HttpResponse, String>>>,
        requests: Mutex<Vec<RecordedRequest>>,
    }

    impl MockTransport {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self::with_results(responses.into_iter().map(Ok).collect())
        }

        fn with_results(results: Vec<std::result::Result<HttpResponse, String>>) -> Self {
            Self {
                queue: Mutex::new(results.into()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn recorded(&self) -> Vec<RecordedRequest> {
            self.requests.lock().expect("requests lock").clone()
        }
    }

    impl HttpTransport for MockTransport {
        fn request(
            &self,
            method: &str,
            url: &str,
            _api_token: &str,
            body: Option<&Value>,
        ) -> Result<HttpResponse> {
            self.requests
                .lock()
                .expect("requests lock")
                .push(RecordedRequest {
                    method: method.to_string(),
                    url: url.to_string(),
                    body: body.cloned(),
                });
            match self.queue.lock().expect("queue lock").pop_front() {
                Some(Ok(resp)) => Ok(resp),
                Some(Err(e)) => Err(anyhow::anyhow!("{e}")),
                None => Err(anyhow::anyhow!("mock transport queue is empty")),
            }
        }
    }

    fn envelope_ok(result: Value) -> HttpResponse {
        HttpResponse {
            status: 200,
            body: json!({"success": true, "errors": [], "result": result}).to_string(),
        }
    }

    fn envelope_err(status: u16, code: i64, message: &str) -> HttpResponse {
        HttpResponse {
            status,
            body: json!({"success": false, "errors": [{"code": code, "message": message}], "result": null})
                .to_string(),
        }
    }

    fn run_bootstrap(transport: &MockTransport) -> Result<BootstrapOutput> {
        bootstrap_tunnel(
            transport,
            "https://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            "zone1",
            "ft-svc",
            "app.example.com",
            3000,
        )
    }

    #[test]
    fn bootstrap_happy_path_uses_create_token_and_creates_dns() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-1", "token": "tunnel-token"})),
            envelope_ok(json!({})),
            envelope_ok(json!({"id": "dns-1"})),
        ]);
        let out = run_bootstrap(&transport).expect("bootstrap must succeed");
        assert_eq!(out.tunnel_id, "tid-1");
        assert_eq!(out.tunnel_token, "tunnel-token");
        assert_eq!(out.dns_record_id.as_deref(), Some("dns-1"));
        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 3, "{recorded:?}");
        assert_eq!(recorded[0].method, "POST");
        assert!(
            recorded[0].url.ends_with("/accounts/acc1/cfd_tunnel"),
            "{}",
            recorded[0].url
        );
        assert_eq!(
            recorded[0].body.as_ref().expect("create body")["name"],
            "ft-svc"
        );
        assert_eq!(
            recorded[0].body.as_ref().expect("create body")["config_src"],
            "cloudflare"
        );
        assert_eq!(recorded[1].method, "PUT");
        assert!(
            recorded[1]
                .url
                .ends_with("/accounts/acc1/cfd_tunnel/tid-1/configurations"),
            "{}",
            recorded[1].url
        );
        let ingress = &recorded[1].body.as_ref().expect("config body")["config"]["ingress"];
        assert_eq!(ingress[0]["hostname"], "app.example.com");
        assert_eq!(ingress[0]["service"], "http://127.0.0.1:3000");
        assert_eq!(ingress[1]["service"], "http_status:404");
        assert_eq!(recorded[2].method, "POST");
        assert!(
            recorded[2].url.ends_with("/zones/zone1/dns_records"),
            "{}",
            recorded[2].url
        );
        assert_eq!(
            recorded[2].body.as_ref().expect("dns body")["type"],
            "CNAME"
        );
        assert_eq!(
            recorded[2].body.as_ref().expect("dns body")["content"],
            "tid-1.cfargotunnel.com"
        );
        assert_eq!(
            recorded[2].body.as_ref().expect("dns body")["proxied"],
            true
        );
    }

    #[test]
    fn bootstrap_fetches_token_when_create_response_omits_it() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-2"})),
            envelope_ok(json!("fetched-token")),
            envelope_ok(json!({})),
            envelope_ok(json!({"id": "dns-2"})),
        ]);
        let out = run_bootstrap(&transport).expect("bootstrap must succeed");
        assert_eq!(out.tunnel_token, "fetched-token");
        let recorded = transport.recorded();
        assert_eq!(recorded[1].method, "GET");
        assert!(
            recorded[1]
                .url
                .ends_with("/accounts/acc1/cfd_tunnel/tid-2/token"),
            "{}",
            recorded[1].url
        );
    }

    #[test]
    fn bootstrap_adopts_existing_dns_record_pointing_at_the_new_tunnel() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-3", "token": "tok"})),
            envelope_ok(json!({})),
            envelope_err(400, 81053, "A record with those attributes already exists."),
            envelope_ok(
                json!([{"id": "dns-existing", "type": "CNAME", "proxied": true, "content": "TID-3.CFARGOTUNNEL.COM"}]),
            ),
        ]);
        let out = run_bootstrap(&transport).expect("bootstrap must adopt the dns record");
        assert_eq!(out.dns_record_id.as_deref(), Some("dns-existing"));
        let recorded = transport.recorded();
        assert!(
            recorded.iter().all(|r| r.method != "DELETE"),
            "adoption must not roll back: {recorded:?}"
        );
        assert!(
            recorded[3].url.contains("type=CNAME&name=app.example.com"),
            "{}",
            recorded[3].url
        );
    }

    #[test]
    fn bootstrap_dns_conflict_fails_loudly_and_rolls_back_the_tunnel() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-4", "token": "tok"})),
            envelope_ok(json!({})),
            envelope_err(400, 81057, "already exists"),
            envelope_ok(json!([{"id": "dns-other", "content": "elsewhere.example.com"}])),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("conflicting dns must fail");
        assert!(
            format!("{err:#}").contains("already pointed at another target"),
            "{err:#}"
        );
        let recorded = transport.recorded();
        assert!(
            recorded
                .iter()
                .any(|r| r.method == "DELETE" && r.url.ends_with("/cfd_tunnel/tid-4")),
            "rollback delete must fire: {recorded:?}"
        );
    }

    #[test]
    fn bootstrap_config_failure_rolls_back_the_tunnel() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-5", "token": "tok"})),
            envelope_err(500, 1000, "configuration rejected"),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("config failure must fail");
        assert!(
            format!("{err:#}").contains("configuration rejected"),
            "{err:#}"
        );
        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 3, "{recorded:?}");
        assert_eq!(recorded[2].method, "DELETE");
        assert!(recorded[2].url.ends_with("/cfd_tunnel/tid-5"));
    }

    #[test]
    fn bootstrap_token_fetch_failure_rolls_back_the_tunnel() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-6"})),
            envelope_err(403, 1000, "token forbidden"),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("token fetch failure must fail");
        assert!(format!("{err:#}").contains("token forbidden"), "{err:#}");
        let recorded = transport.recorded();
        assert!(
            recorded
                .iter()
                .any(|r| r.method == "DELETE" && r.url.ends_with("/cfd_tunnel/tid-6")),
            "{recorded:?}"
        );
    }

    #[test]
    fn bootstrap_errors_never_leak_secrets() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-7", "token": "tunnel-secret-value"})),
            envelope_err(500, 1000, "bad api-secret-token and tunnel-secret-value"),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("config failure must fail");
        let text = format!("{err:#}");
        assert!(!text.contains("api-secret-token"), "{text}");
        assert!(!text.contains("tunnel-secret-value"), "{text}");
        let transport =
            MockTransport::new(vec![envelope_err(401, 1000, "invalid api-secret-token")]);
        let err = run_bootstrap(&transport).expect_err("create failure must fail");
        assert!(!format!("{err:#}").contains("api-secret-token"), "{err:#}");
    }

    #[test]
    fn delete_tunnel_removes_dns_then_tunnel_and_tolerates_404() {
        let transport = MockTransport::new(vec![
            envelope_err(404, 1000, "not found"),
            envelope_ok(json!({})),
        ]);
        delete_tunnel(
            &transport,
            "https://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            Some("zone1"),
            Some("dns-1"),
            "tid-1",
        )
        .expect("404 dns delete must be tolerated");
        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0].method, "DELETE");
        assert!(recorded[0].url.ends_with("/zones/zone1/dns_records/dns-1"));
        assert_eq!(recorded[1].method, "DELETE");
        assert!(recorded[1].url.ends_with("/accounts/acc1/cfd_tunnel/tid-1"));
        let transport = MockTransport::new(vec![envelope_err(404, 1000, "not found")]);
        delete_tunnel(
            &transport,
            "https://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            None,
            None,
            "tid-1",
        )
        .expect("404 tunnel delete must be tolerated");
    }

    #[test]
    fn bootstrap_rejects_a_dns_only_record_and_rolls_back() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-dnsonly", "token": "tok"})),
            envelope_ok(json!({})),
            envelope_err(400, 81053, "already exists"),
            envelope_ok(
                json!([{"id": "dns-only", "type": "CNAME", "proxied": false, "content": "tid-dnsonly.cfargotunnel.com"}]),
            ),
            envelope_ok(json!({})),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("a DNS-only record must not be adopted");
        assert!(
            format!("{err:#}").contains("not proxied"),
            "refusal must name the proxied requirement: {err:#}"
        );
        assert!(
            !format!("{err:#}").contains("rollback failed"),
            "rollback must succeed: {err:#}"
        );
        let recorded = transport.recorded();
        assert!(
            recorded
                .iter()
                .any(|r| r.method == "DELETE" && r.url.ends_with("/cfd_tunnel/tid-dnsonly")),
            "rollback delete must fire: {recorded:?}"
        );
    }

    #[test]
    fn bootstrap_dns_post_transport_error_rolls_back_dns_and_tunnel_and_names_tunnel() {
        let transport = MockTransport::with_results(vec![
            Ok(envelope_ok(
                json!({"id": "tid-transport", "token": "tunnel-secret-value"}),
            )),
            Ok(envelope_ok(json!({}))),
            Err("connection reset by peer api-secret-token tunnel-secret-value".to_string()),
            Ok(envelope_ok(json!([
                {"id": "dns-transport", "type": "CNAME", "proxied": true, "content": "tid-transport.cfargotunnel.com"},
                {"id": "dns-other", "type": "CNAME", "proxied": true, "content": "elsewhere.example.com"}
            ]))),
            Ok(envelope_ok(json!({}))),
            Ok(envelope_ok(json!({}))),
        ]);
        let err = run_bootstrap(&transport).expect_err("a DNS transport error must fail");
        let text = format!("{err:#}");
        assert!(text.contains("connection reset"), "{text}");
        assert!(text.contains("tid-transport"), "{text}");
        assert!(!text.contains("api-secret-token"), "{text}");
        assert!(!text.contains("tunnel-secret-value"), "{text}");
        let recorded = transport.recorded();
        assert_eq!(recorded[2].method, "POST");
        assert!(
            recorded[2].url.ends_with("/zones/zone1/dns_records"),
            "{}",
            recorded[2].url
        );
        assert_eq!(recorded[3].method, "GET");
        assert!(
            recorded[3]
                .url
                .contains("zones/zone1/dns_records?type=CNAME&name=app.example.com"),
            "{}",
            recorded[3].url
        );
        assert_eq!(recorded[4].method, "DELETE");
        assert!(
            recorded[4]
                .url
                .ends_with("/zones/zone1/dns_records/dns-transport"),
            "{}",
            recorded[4].url
        );
        assert_eq!(recorded[5].method, "DELETE");
        assert!(
            recorded[5]
                .url
                .ends_with("/accounts/acc1/cfd_tunnel/tid-transport"),
            "{}",
            recorded[5].url
        );
        assert!(
            recorded
                .iter()
                .all(|r| !r.url.ends_with("/dns_records/dns-other")),
            "a record pointing elsewhere must not be deleted: {recorded:?}"
        );
    }

    #[test]
    fn bootstrap_dns_unparseable_or_empty_id_rolls_back_created_record_before_tunnel() {
        for (tunnel_id, dns_resp) in [
            (
                "tid-unparseable",
                HttpResponse {
                    status: 200,
                    body: "not json".to_string(),
                },
            ),
            ("tid-emptyid", envelope_ok(json!({"id": "  "}))),
        ] {
            let transport = MockTransport::new(vec![
                envelope_ok(json!({"id": tunnel_id, "token": "tunnel-secret-value"})),
                envelope_ok(json!({})),
                dns_resp,
                envelope_ok(
                    json!([{"id": "dns-created", "type": "CNAME", "proxied": true, "content": format!("{tunnel_id}.cfargotunnel.com")}]),
                ),
                envelope_ok(json!({})),
                envelope_ok(json!({})),
            ]);
            let err = run_bootstrap(&transport).expect_err("a bad DNS result must fail");
            let text = format!("{err:#}");
            assert!(text.contains(tunnel_id), "{text}");
            assert!(!text.contains("tunnel-secret-value"), "{text}");
            let recorded = transport.recorded();
            let dns_delete = recorded.iter().position(|r| {
                r.method == "DELETE" && r.url.ends_with("/zones/zone1/dns_records/dns-created")
            });
            let tunnel_delete = recorded.iter().position(|r| {
                r.method == "DELETE" && r.url.ends_with(&format!("/cfd_tunnel/{tunnel_id}"))
            });
            assert!(
                dns_delete.is_some_and(|dns| tunnel_delete.is_some_and(|tunnel| dns < tunnel)),
                "created DNS record must be deleted before the tunnel: {recorded:?}"
            );
        }
    }

    #[test]
    fn bootstrap_dns_only_rollback_deletes_the_unproxied_record_before_the_tunnel() {
        let transport = MockTransport::new(vec![
            envelope_ok(json!({"id": "tid-dnsonly2", "token": "tok"})),
            envelope_ok(json!({})),
            envelope_err(400, 81053, "already exists"),
            envelope_ok(
                json!([{"id": "dns-only2", "type": "CNAME", "proxied": false, "content": "tid-dnsonly2.cfargotunnel.com"}]),
            ),
            envelope_ok(json!({})),
            envelope_ok(json!({})),
        ]);
        let err = run_bootstrap(&transport).expect_err("a DNS-only record must not be adopted");
        assert!(format!("{err:#}").contains("not proxied"), "{err:#}");
        let recorded = transport.recorded();
        let dns_delete = recorded.iter().position(|r| {
            r.method == "DELETE" && r.url.ends_with("/zones/zone1/dns_records/dns-only2")
        });
        let tunnel_delete = recorded
            .iter()
            .position(|r| r.method == "DELETE" && r.url.ends_with("/cfd_tunnel/tid-dnsonly2"));
        assert!(
            dns_delete.is_some_and(|dns| tunnel_delete.is_some_and(|tunnel| dns < tunnel)),
            "unproxied record must be deleted before the tunnel: {recorded:?}"
        );
    }

    #[test]
    fn bootstrap_dns_rollback_failure_is_folded_into_the_error_without_secrets() {
        let transport = MockTransport::with_results(vec![
            Ok(envelope_ok(
                json!({"id": "tid-rollbackfail", "token": "tunnel-secret-value"}),
            )),
            Ok(envelope_ok(json!({}))),
            Err("dns post failed api-secret-token".to_string()),
            Ok(envelope_err(
                500,
                1000,
                "list failed api-secret-token tunnel-secret-value",
            )),
            Ok(envelope_ok(json!({}))),
        ]);
        let err = run_bootstrap(&transport).expect_err("a DNS transport error must fail");
        let text = format!("{err:#}");
        assert!(text.contains("rollback failed"), "{text}");
        assert!(text.contains("tid-rollbackfail"), "{text}");
        assert!(text.contains("may have been left behind"), "{text}");
        assert!(!text.contains("api-secret-token"), "{text}");
        assert!(!text.contains("tunnel-secret-value"), "{text}");
        let recorded = transport.recorded();
        assert!(
            recorded
                .iter()
                .any(|r| r.method == "DELETE" && r.url.ends_with("/cfd_tunnel/tid-rollbackfail")),
            "tunnel rollback must still be attempted after a DNS list failure: {recorded:?}"
        );
    }

    #[test]
    fn with_dns_rollback_wording_mentions_dns_only_when_ids_were_deleted() {
        let transport = MockTransport::new(vec![envelope_ok(json!({}))]);
        let err = with_dns_rollback(
            &transport,
            "https://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            "zone1",
            "app.example.com",
            "tid-no-dns",
            &["api-secret-token"],
            Some(&[]),
            anyhow::anyhow!("already pointed at another target"),
        );
        let text = format!("{err:#}");
        assert!(text.contains("rolled back tunnel tid-no-dns"), "{text}");
        assert!(!text.contains("DNS"), "{text}");
        assert!(!text.contains("rollback failed"), "{text}");

        let transport = MockTransport::new(vec![envelope_ok(json!({})), envelope_ok(json!({}))]);
        let err = with_dns_rollback(
            &transport,
            "https://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            "zone1",
            "app.example.com",
            "tid-with-dns",
            &["api-secret-token"],
            Some(&["dns-1".to_string()]),
            anyhow::anyhow!("not proxied"),
        );
        let text = format!("{err:#}");
        assert!(text.contains("DNS"), "{text}");
        assert!(text.contains("tid-with-dns"), "{text}");
        assert!(!text.contains("rollback failed"), "{text}");
    }

    #[test]
    fn bootstrap_output_debug_redacts_the_tunnel_token() {
        let out = BootstrapOutput {
            tunnel_id: "tid-1".to_string(),
            tunnel_token: "super-secret-token".to_string(),
            dns_record_id: Some("dns-1".to_string()),
        };
        let rendered = format!("{out:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[test]
    fn non_loopback_http_api_base_is_refused_before_any_request() {
        let transport = MockTransport::new(vec![]);
        let err = bootstrap_tunnel(
            &transport,
            "http://api.cloudflare.com/client/v4",
            "api-secret-token",
            "acc1",
            "zone1",
            "ft-svc",
            "app.example.com",
            3000,
        )
        .expect_err("cleartext non-loopback API base must be refused");
        assert!(format!("{err:#}").contains("https://"), "{err:#}");
        assert!(
            transport.recorded().is_empty(),
            "no request may be sent over cleartext http"
        );
        let delete_err = delete_tunnel(
            &transport,
            "http://example.com/client/v4",
            "api-secret-token",
            "acc1",
            None,
            None,
            "tid-1",
        )
        .expect_err("cleartext delete must be refused too");
        assert!(
            format!("{delete_err:#}").contains("https://"),
            "{delete_err:#}"
        );
    }

    #[test]
    fn api_base_url_rejects_authority_bypasses() {
        for url in [
            "http://127.0.0.1:x@attacker.example/client/v4",
            "http://localhost:80@attacker.example/client/v4",
            "http://127.0.0.1@attacker.example/client/v4",
            "http://[::1]@attacker.example/client/v4",
            "http://127.0.0.1.evil.example/",
            "http://evil.example/127.0.0.1",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:123456",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:80@127.0.0.2",
            "http://127.0.0.1\\@evil.example",
            "http://[::1]x",
            "http://localhost./",
            "HTTP://127.0.0.1",
            "https://api.cloudflare.com@evil.example/client/v4",
            "https://api.cloudflare.com/client/v4#frag",
            "https://api.cloudflare.com/client/v4?x=1",
            "https://api.cloudflare.com\\@evil.example",
            "https://api.cloudflare.com/clïent/v4",
            "http://127.0.0.1:/client/v4",
            "http://[::1]:",
        ] {
            let err = ensure_api_base_url_allowed(url)
                .expect_err(&format!("bypass must be rejected: {url}"));
            assert!(
                format!("{err:#}").contains("https://"),
                "rejection for {url} must name https://: {err:#}"
            );
        }
    }

    #[test]
    fn api_base_url_accepts_loopback_http_and_https() {
        for url in [
            "http://127.0.0.1",
            "http://127.0.0.1:8787/client/v4",
            "http://127.0.0.1:65535",
            "http://localhost",
            "http://localhost:8080/client/v4",
            "http://[::1]",
            "http://[::1]:8080/client/v4",
            "https://api.cloudflare.com/client/v4",
        ] {
            assert!(
                ensure_api_base_url_allowed(url).is_ok(),
                "valid base url must be accepted: {url}"
            );
        }
    }
}
