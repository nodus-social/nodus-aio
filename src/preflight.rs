//! Deployment completeness gate and live remote service type/status verification.
//!
//! Before AIO starts or updates a stack with unmanaged services, `run` checks every
//! static completeness requirement and probes each configured external endpoint to verify
//! reachability, health, and service identity (for example rejecting a `nodus-feed` URL
//! entered in the `nodus-api` slot or a non-PostgreSQL port entered as Postgres).

use std::time::{Duration, Instant};

use reqwest::header::CONTENT_TYPE;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{normalize_http_url, parse_host_port, Config, ExternalPostgres};
use crate::stack::ROLES;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PG_PACKET: usize = 65_536;

/// Summary returned by `POST /api/preflight` and attached to rejected start/update errors.
#[derive(Debug, Clone, Serialize)]
pub struct PreflightReport {
    pub ready: bool,
    pub blocking_errors: Vec<String>,
    pub warnings: Vec<String>,
    pub checks: Vec<ServiceCheck>,
}

/// Result of checking one stack role.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceCheck {
    pub role: String,
    pub mode: String,
    pub target: Option<String>,
    /// `"managed"`, `"ok"`, `"warning"`, or `"error"`.
    pub status: String,
    pub detected_type: Option<String>,
    pub detail: String,
    pub latency_ms: Option<u64>,
}

impl ServiceCheck {
    fn managed(role: &str) -> Self {
        Self {
            role: role.to_owned(),
            mode: "managed".to_owned(),
            target: None,
            status: "managed".to_owned(),
            detected_type: None,
            detail: "managed by AIO".to_owned(),
            latency_ms: None,
        }
    }

    fn ok(
        role: &str,
        target: impl Into<String>,
        detected_type: &str,
        detail: impl Into<String>,
        latency_ms: u64,
    ) -> Self {
        Self {
            role: role.to_owned(),
            mode: "unmanaged".to_owned(),
            target: Some(target.into()),
            status: "ok".to_owned(),
            detected_type: Some(detected_type.to_owned()),
            detail: detail.into(),
            latency_ms: Some(latency_ms),
        }
    }

    fn warning(role: &str, target: Option<String>, detail: impl Into<String>) -> Self {
        Self {
            role: role.to_owned(),
            mode: "unmanaged".to_owned(),
            target,
            status: "warning".to_owned(),
            detected_type: None,
            detail: detail.into(),
            latency_ms: None,
        }
    }

    fn error(
        role: &str,
        target: Option<String>,
        detected_type: Option<String>,
        detail: impl Into<String>,
        latency_ms: Option<u64>,
    ) -> Self {
        Self {
            role: role.to_owned(),
            mode: "unmanaged".to_owned(),
            target,
            status: "error".to_owned(),
            detected_type,
            detail: detail.into(),
            latency_ms,
        }
    }
}

/// Runs static completeness checks and concurrent live probes for all unmanaged services.
pub async fn run(config: &Config) -> PreflightReport {
    let mut blocking_errors = match config.validate_deployment_completeness() {
        Ok(()) => Vec::new(),
        Err(errs) => errs,
    };

    let client = match reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => Some(client),
        Err(error) => {
            blocking_errors.push(format!("failed to build HTTP probe client: {error}"));
            None
        }
    };

    let mut handles = Vec::new();
    for role in ROLES {
        if config.services.is_managed(role) {
            handles.push(tokio::spawn(async move { ServiceCheck::managed(role) }));
            continue;
        }
        let cfg = config.clone();
        let cli = client.clone();
        handles.push(tokio::spawn(async move {
            probe_role(role, &cfg, cli.as_ref()).await
        }));
    }

    let mut checks = Vec::with_capacity(ROLES.len());
    let mut warnings = Vec::new();
    for handle in handles {
        let check = match handle.await {
            Ok(check) => check,
            Err(error) => ServiceCheck::error(
                "unknown",
                None,
                None,
                format!("probe task failed: {error}"),
                None,
            ),
        };
        if check.status == "warning" {
            warnings.push(format!("{}: {}", check.role, check.detail));
        } else if check.status == "error" {
            let msg = format!("{}: {}", check.role, check.detail);
            if !blocking_errors.contains(&msg) {
                blocking_errors.push(msg);
            }
        }
        checks.push(check);
    }

    let ready = blocking_errors.is_empty() && checks.iter().all(|c| c.status != "error");
    PreflightReport {
        ready,
        blocking_errors,
        warnings,
        checks,
    }
}

async fn probe_role(role: &str, config: &Config, client: Option<&reqwest::Client>) -> ServiceCheck {
    match role {
        "postgres" => probe_postgres(&config.external_postgres).await,
        "api" | "media" | "feed" | "web" => {
            let raw = config.services.external_url(role);
            if raw.is_empty() {
                return ServiceCheck::error(
                    role,
                    None,
                    None,
                    format!("{role} is unmanaged and requires an external_url"),
                    None,
                );
            }
            if let Err(error) = crate::config::validate_external_url(role, raw) {
                return ServiceCheck::error(role, Some(raw.to_owned()), None, error, None);
            }
            let Some(client) = client else {
                return ServiceCheck::error(
                    role,
                    Some(raw.to_owned()),
                    None,
                    "HTTP probe client unavailable",
                    None,
                );
            };
            let base = normalize_http_url(raw);
            let started = Instant::now();
            let result = tokio::time::timeout(PROBE_TIMEOUT, async {
                match role {
                    "api" => probe_api(client, &base).await,
                    "media" => probe_media(client, &base).await,
                    "feed" => probe_feed(client, &base).await,
                    "web" => probe_web(client, &base).await,
                    _ => unreachable!(),
                }
            })
            .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match result {
                Ok(Ok((detected, detail))) => {
                    ServiceCheck::ok(role, base, detected, detail, elapsed)
                }
                Ok(Err((detected, detail))) => {
                    ServiceCheck::error(role, Some(base), detected, detail, Some(elapsed))
                }
                Err(_) => ServiceCheck::error(
                    role,
                    Some(base),
                    None,
                    "timed out waiting for service response",
                    Some(elapsed),
                ),
            }
        }
        "scan" | "prune" | "calc" => {
            let raw = config.services.external_url(role);
            if raw.is_empty() {
                return ServiceCheck::warning(
                    role,
                    None,
                    "unmanaged worker; no telemetry endpoint configured to verify",
                );
            }
            probe_tcp(role, raw, "telemetry-tcp").await
        }
        "caddy" => {
            let raw = config.services.external_url(role);
            if raw.is_empty() {
                return ServiceCheck::warning(
                    role,
                    None,
                    "unmanaged ingress; ensure external reverse proxy routes to managed sockets or upstreams",
                );
            }
            if raw.starts_with("http://") || raw.starts_with("https://") {
                probe_ingress_http(raw, client).await
            } else {
                probe_tcp("caddy", raw, "external-ingress").await
            }
        }
        _ => ServiceCheck::error(role, None, None, "unknown service role", None),
    }
}

async fn probe_tcp(role: &str, raw: &str, detected_type: &str) -> ServiceCheck {
    let (host, port) = match parse_host_port(raw) {
        Ok(pair) => pair,
        Err(error) => {
            return ServiceCheck::error(role, Some(raw.to_owned()), None, error, None);
        }
    };
    let target = format!("{}:{port}", crate::config::format_host_for_url(&host));
    let started = Instant::now();
    match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(_stream)) => ServiceCheck::ok(
            role,
            target,
            detected_type,
            "TCP endpoint reachable",
            started.elapsed().as_millis() as u64,
        ),
        Ok(Err(error)) => ServiceCheck::error(
            role,
            Some(target),
            None,
            format!("TCP connection failed: {error}"),
            Some(started.elapsed().as_millis() as u64),
        ),
        Err(_) => ServiceCheck::error(
            role,
            Some(target),
            None,
            "TCP connection timed out",
            Some(started.elapsed().as_millis() as u64),
        ),
    }
}

async fn probe_ingress_http(raw: &str, client: Option<&reqwest::Client>) -> ServiceCheck {
    if let Err(error) = crate::config::validate_external_url("caddy", raw) {
        return ServiceCheck::error("caddy", Some(raw.to_owned()), None, error, None);
    }
    let Some(client) = client else {
        return ServiceCheck::error(
            "caddy",
            Some(raw.to_owned()),
            None,
            "HTTP probe client unavailable",
            None,
        );
    };
    let url = normalize_http_url(raw);
    let started = Instant::now();
    match tokio::time::timeout(PROBE_TIMEOUT, client.get(&url).send()).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            let elapsed = started.elapsed().as_millis() as u64;
            if status.is_server_error() {
                ServiceCheck::error(
                    "caddy",
                    Some(url),
                    Some("external-ingress".to_owned()),
                    format!("external ingress returned HTTP {}", status.as_u16()),
                    Some(elapsed),
                )
            } else {
                ServiceCheck::ok(
                    "caddy",
                    url,
                    "external-ingress",
                    format!("external ingress reachable (HTTP {})", status.as_u16()),
                    elapsed,
                )
            }
        }
        Ok(Err(error)) => ServiceCheck::error(
            "caddy",
            Some(url),
            None,
            format!("external ingress unreachable: {error}"),
            Some(started.elapsed().as_millis() as u64),
        ),
        Err(_) => ServiceCheck::error(
            "caddy",
            Some(url),
            None,
            "external ingress probe timed out",
            Some(started.elapsed().as_millis() as u64),
        ),
    }
}

fn build_ssl_request() -> [u8; 8] {
    [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]
}

fn build_startup_message(user: &str, database: &str) -> Vec<u8> {
    let mut params = Vec::with_capacity(user.len() + database.len() + 24);
    params.extend_from_slice(&196_608u32.to_be_bytes());
    params.extend_from_slice(b"user\0");
    params.extend_from_slice(user.as_bytes());
    params.push(0);
    params.extend_from_slice(b"database\0");
    params.extend_from_slice(database.as_bytes());
    params.push(0);
    params.push(0);

    let total_len = (4 + params.len()) as u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_be_bytes());
    msg.extend_from_slice(&params);
    msg
}

fn build_password_message(password: &str) -> Vec<u8> {
    let len = (4 + password.len() + 1) as u32;
    let mut msg = Vec::with_capacity(1 + len as usize);
    msg.push(b'p');
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(password.as_bytes());
    msg.push(0);
    msg
}

async fn read_pg_message(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("failed to read PostgreSQL response: {e}"))?;
    let msg_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=MAX_PG_PACKET).contains(&len) {
        return Err("remote endpoint did not respond with PostgreSQL wire protocol".to_owned());
    }
    let mut payload = vec![0u8; len - 4];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("failed to read PostgreSQL payload: {e}"))?;
    }
    Ok((msg_type, payload))
}

fn parse_pg_error(payload: &[u8]) -> (Option<String>, String) {
    let mut sqlstate = None;
    let mut message = None;
    let mut idx = 0;
    while idx < payload.len() {
        let code = payload[idx];
        idx += 1;
        if code == 0 {
            break;
        }
        let Some(end) = payload[idx..].iter().position(|b| *b == 0) else {
            break;
        };
        let value = String::from_utf8_lossy(&payload[idx..idx + end]).into_owned();
        idx += end + 1;
        match code {
            b'C' => sqlstate = Some(value),
            b'M' => message = Some(value),
            _ => {}
        }
    }
    (
        sqlstate,
        message.unwrap_or_else(|| "unknown error".to_owned()),
    )
}

pub async fn probe_postgres(pg: &ExternalPostgres) -> ServiceCheck {
    let host = pg.host.trim();
    let user = pg.username.trim();
    let db = pg.database.trim();
    let ssl_mode = pg.ssl_mode.trim();
    if host.is_empty() || pg.port == 0 || user.is_empty() || db.is_empty() {
        return ServiceCheck::error(
            "postgres",
            None,
            None,
            "external_postgres host, port, database, and username are required",
            None,
        );
    }
    let target = format!("{}:{}", crate::config::format_host_for_url(host), pg.port);
    let started = Instant::now();
    let result = tokio::time::timeout(PROBE_TIMEOUT, async {
        probe_postgres_inner(host, pg.port, user, db, &pg.password, ssl_mode).await
    })
    .await;
    let elapsed = started.elapsed().as_millis() as u64;
    match result {
        Ok(Ok(detail)) => ServiceCheck::ok("postgres", target, "postgresql", detail, elapsed),
        Ok(Err((detected, detail))) => {
            ServiceCheck::error("postgres", Some(target), detected, detail, Some(elapsed))
        }
        Err(_) => ServiceCheck::error(
            "postgres",
            Some(target),
            None,
            "PostgreSQL probe timed out",
            Some(elapsed),
        ),
    }
}

async fn probe_postgres_inner(
    host: &str,
    port: u16,
    user: &str,
    database: &str,
    password: &str,
    ssl_mode: &str,
) -> Result<String, (Option<String>, String)> {
    let host_inner = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let mut stream = TcpStream::connect((host_inner, port))
        .await
        .map_err(|e| (None, format!("cannot connect to PostgreSQL: {e}")))?;

    let ssl_required = matches!(ssl_mode, "require" | "verify-ca" | "verify-full");
    let mut server_supports_ssl = false;

    if ssl_mode != "disable" {
        let ssl_req = build_ssl_request();
        stream
            .write_all(&ssl_req)
            .await
            .map_err(|e| (None, format!("PostgreSQL SSL handshake write failed: {e}")))?;
        let mut reply = [0u8; 1];
        stream.read_exact(&mut reply).await.map_err(|_| {
            (
                None,
                "remote endpoint closed connection during PostgreSQL SSL handshake".to_owned(),
            )
        })?;
        match reply[0] {
            b'S' => {
                // Real PostgreSQL sends a single 'S' byte and waits for a TLS ClientHello.
                // Guard against banner protocols like SSH ("SSH-2.0-...") whose first byte is 'S'.
                let mut trailing = [0u8; 1];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(75), stream.read(&mut trailing))
                        .await
                {
                    if n > 0 {
                        return Err((
                            None,
                            "remote endpoint does not speak PostgreSQL wire protocol".to_owned(),
                        ));
                    }
                }
                server_supports_ssl = true;
                if ssl_required {
                    return Ok(
                        "PostgreSQL reachable and supports TLS (certificate/auth checked on connect)"
                            .to_owned(),
                    );
                }
                // Reconnect without SSLRequest so we can probe StartupMessage cleanly.
                stream = TcpStream::connect((host_inner, port)).await.map_err(|e| {
                    (
                        Some("postgresql".to_owned()),
                        format!("PostgreSQL reconnect failed: {e}"),
                    )
                })?;
            }
            b'N' => {
                if ssl_required {
                    return Err((
                        Some("postgresql".to_owned()),
                        format!(
                            "PostgreSQL server does not support TLS required by ssl_mode '{ssl_mode}'"
                        ),
                    ));
                }
            }
            _ => {
                return Err((
                    None,
                    "remote endpoint does not speak PostgreSQL wire protocol".to_owned(),
                ));
            }
        }
    }

    let startup = build_startup_message(user, database);
    stream
        .write_all(&startup)
        .await
        .map_err(|e| (None, format!("PostgreSQL startup write failed: {e}")))?;

    let (msg_type, payload) = read_pg_message(&mut stream).await.map_err(|e| (None, e))?;

    match msg_type {
        b'R' if payload.len() >= 4 => {
            let auth_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            match auth_code {
                0 => Ok("PostgreSQL reachable and authenticated (trust)".to_owned()),
                3 => {
                    if password.is_empty() {
                        return Err((
                            Some("postgresql".to_owned()),
                            "PostgreSQL requires a cleartext password but none was provided"
                                .to_owned(),
                        ));
                    }
                    let pw = build_password_message(password);
                    stream.write_all(&pw).await.map_err(|e| {
                        (
                            Some("postgresql".to_owned()),
                            format!("PostgreSQL password write failed: {e}"),
                        )
                    })?;
                    let (resp_type, resp_payload) = read_pg_message(&mut stream)
                        .await
                        .map_err(|e| (Some("postgresql".to_owned()), e))?;
                    match resp_type {
                        b'R' if resp_payload.len() >= 4
                            && u32::from_be_bytes([
                                resp_payload[0],
                                resp_payload[1],
                                resp_payload[2],
                                resp_payload[3],
                            ]) == 0 =>
                        {
                            Ok("PostgreSQL reachable and authenticated".to_owned())
                        }
                        b'E' => {
                            let (sqlstate, msg) = parse_pg_error(&resp_payload);
                            Err((
                                Some("postgresql".to_owned()),
                                format_pg_rejection(sqlstate.as_deref(), &msg),
                            ))
                        }
                        _ => Err((
                            Some("postgresql".to_owned()),
                            "PostgreSQL returned unexpected authentication response".to_owned(),
                        )),
                    }
                }
                5 => Ok("PostgreSQL reachable (MD5 auth requested)".to_owned()),
                10 => Ok("PostgreSQL reachable (SCRAM/SASL auth requested)".to_owned()),
                other => Ok(format!(
                    "PostgreSQL wire protocol detected (auth code {other})"
                )),
            }
        }
        b'E' => {
            let (sqlstate, msg) = parse_pg_error(&payload);
            let lower = msg.to_ascii_lowercase();
            if server_supports_ssl
                && (lower.contains("no encryption")
                    || lower.contains("ssl")
                    || lower.contains("tls"))
            {
                return Ok("PostgreSQL reachable (TLS required by server)".to_owned());
            }
            Err((
                Some("postgresql".to_owned()),
                format_pg_rejection(sqlstate.as_deref(), &msg),
            ))
        }
        _ => Err((
            None,
            "remote endpoint did not respond with PostgreSQL wire protocol".to_owned(),
        )),
    }
}

fn format_pg_rejection(sqlstate: Option<&str>, message: &str) -> String {
    match sqlstate {
        Some(code) => format!("PostgreSQL rejected connection ({code}): {message}"),
        None => format!("PostgreSQL rejected connection: {message}"),
    }
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<(u16, Option<Value>), String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    let code = resp.status().as_u16();
    let json = resp.json::<Value>().await.ok();
    Ok((code, json))
}

fn is_feed_meta(meta: &Value) -> bool {
    let is_api_v1 = meta.get("api").and_then(Value::as_str) == Some("1");
    let has_contract = meta.get("contract").and_then(Value::as_str).is_some();
    let features = meta.get("features").and_then(Value::as_array);
    let has_feed_features = features.is_some_and(|arr| {
        let has_accounts = arr.iter().any(|v| v.as_str() == Some("feed_accounts"));
        let has_sync = arr.iter().any(|v| v.as_str() == Some("sync_token"));
        has_accounts && has_sync
    });
    is_api_v1 && has_contract && has_feed_features
}

fn is_media_openapi(doc: &Value) -> bool {
    let has_openapi = doc.get("openapi").and_then(Value::as_str).is_some();
    let has_paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .is_some_and(|paths| {
            paths.contains_key("/media/{id}") || paths.contains_key("/media/default-avatar.png")
        });
    has_openapi && has_paths
}

async fn detect_other_service(client: &reqwest::Client, base: &str) -> Option<&'static str> {
    if let Ok((200, Some(doc))) = get_json(client, &format!("{base}/media/openapi.json")).await {
        if is_media_openapi(&doc) {
            return Some("nodus-media");
        }
    }
    if let Ok((200, Some(meta))) = get_json(client, &format!("{base}/api/v1/meta")).await {
        if meta.get("api").and_then(Value::as_str) == Some("1")
            && meta.get("contract").and_then(Value::as_str).is_some()
        {
            if let Ok((200, Some(inst))) =
                get_json(client, &format!("{base}/api/v1/instance")).await
            {
                if inst.is_object() {
                    return Some("nodus-api");
                }
            }
            if is_feed_meta(&meta) {
                return Some("nodus-feed");
            }
        }
    }
    if let Ok((200, Some(health))) = get_json(client, &format!("{base}/healthz")).await {
        if health.get("status").and_then(Value::as_str) == Some("ok") {
            if let Ok(sw) = client.get(format!("{base}/sw.js")).send().await {
                let is_js = sw
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("javascript"));
                if sw.status().as_u16() == 200 && is_js {
                    return Some("nodus-web");
                }
            }
        }
    }
    None
}

async fn mismatch_error(
    client: &reqwest::Client,
    base: &str,
    expected: &str,
    fallback_detail: String,
) -> (Option<String>, String) {
    if let Some(detected) = detect_other_service(client, base).await {
        if detected != expected {
            return (
                Some(detected.to_owned()),
                format!("detected {detected} instead of {expected}"),
            );
        }
    }
    (None, fallback_detail)
}

async fn probe_api(
    client: &reqwest::Client,
    base: &str,
) -> Result<(&'static str, String), (Option<String>, String)> {
    let readyz = client
        .get(format!("{base}/readyz"))
        .send()
        .await
        .map_err(|e| (None, format!("cannot reach nodus-api: {e}")))?;
    let ready_code = readyz.status().as_u16();
    if ready_code != 200 {
        let detail = if ready_code == 503 {
            "nodus-api /readyz returned 503 (database not ready or migrations behind)".to_owned()
        } else {
            format!("nodus-api /readyz returned HTTP {ready_code}")
        };
        return Err(mismatch_error(client, base, "nodus-api", detail).await);
    }

    let (meta_code, meta_json) = get_json(client, &format!("{base}/api/v1/meta"))
        .await
        .map_err(|e| (None, e))?;
    let Some(meta) = meta_json.filter(|_| meta_code == 200) else {
        return Err(mismatch_error(
            client,
            base,
            "nodus-api",
            format!("expected JSON from /api/v1/meta (got HTTP {meta_code})"),
        )
        .await);
    };
    let Some(contract) = meta.get("contract").and_then(Value::as_str) else {
        return Err(mismatch_error(
            client,
            base,
            "nodus-api",
            "/api/v1/meta is missing contract version".to_owned(),
        )
        .await);
    };
    if meta.get("api").and_then(Value::as_str) != Some("1") {
        return Err(mismatch_error(
            client,
            base,
            "nodus-api",
            "/api/v1/meta did not report api=\"1\"".to_owned(),
        )
        .await);
    }

    let (inst_code, inst_json) = get_json(client, &format!("{base}/api/v1/instance"))
        .await
        .map_err(|e| (None, e))?;
    if inst_code != 200 || !inst_json.as_ref().is_some_and(Value::is_object) {
        if is_feed_meta(&meta) {
            return Err((
                Some("nodus-feed".to_owned()),
                "detected nodus-feed instead of nodus-api".to_owned(),
            ));
        }
        return Err(mismatch_error(
            client,
            base,
            "nodus-api",
            format!("expected JSON object from /api/v1/instance (got HTTP {inst_code})"),
        )
        .await);
    }

    Ok(("nodus-api", format!("ready (contract {contract})")))
}

async fn probe_media(
    client: &reqwest::Client,
    base: &str,
) -> Result<(&'static str, String), (Option<String>, String)> {
    let (code, doc) = get_json(client, &format!("{base}/media/openapi.json"))
        .await
        .map_err(|e| (None, format!("cannot reach nodus-media: {e}")))?;
    if code == 200 {
        if let Some(doc) = doc {
            if is_media_openapi(&doc) {
                return Ok((
                    "nodus-media",
                    "media service verified via OpenAPI".to_owned(),
                ));
            }
        }
    }
    if code == 404 {
        let resp = client
            .get(format!("{base}/media/default-avatar.png"))
            .send()
            .await
            .map_err(|e| (None, format!("cannot reach nodus-media fallback: {e}")))?;
        let is_png = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("image/png"));
        if resp.status().as_u16() == 200 && is_png {
            return Ok((
                "nodus-media",
                "media service verified via default-avatar.png".to_owned(),
            ));
        }
    }
    Err(mismatch_error(
        client,
        base,
        "nodus-media",
        format!("endpoint did not identify as nodus-media (/media/openapi.json HTTP {code})"),
    )
    .await)
}

async fn probe_feed(
    client: &reqwest::Client,
    base: &str,
) -> Result<(&'static str, String), (Option<String>, String)> {
    let (ready_code, ready_json) = get_json(client, &format!("{base}/readyz"))
        .await
        .map_err(|e| (None, format!("cannot reach nodus-feed: {e}")))?;
    let Some(ready) = ready_json else {
        return Err(mismatch_error(
            client,
            base,
            "nodus-feed",
            format!("expected JSON from nodus-feed /readyz (got HTTP {ready_code})"),
        )
        .await);
    };
    let status = ready.get("status").and_then(Value::as_str);
    let database = ready.get("database").and_then(Value::as_bool);
    if ready_code != 200 || status != Some("ok") || database != Some(true) {
        return Err((
            Some("nodus-feed".to_owned()),
            format!(
                "nodus-feed is not ready (HTTP {ready_code}, status={}, database={})",
                status.unwrap_or("unknown"),
                database
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "unknown".to_owned())
            ),
        ));
    }

    let (meta_code, meta_json) = get_json(client, &format!("{base}/api/v1/meta"))
        .await
        .map_err(|e| (None, e))?;
    let Some(meta) = meta_json.filter(|_| meta_code == 200) else {
        return Err(mismatch_error(
            client,
            base,
            "nodus-feed",
            format!("expected JSON from /api/v1/meta (got HTTP {meta_code})"),
        )
        .await);
    };
    if !is_feed_meta(&meta) {
        return Err(mismatch_error(
            client,
            base,
            "nodus-feed",
            "/api/v1/meta did not advertise nodus-feed features".to_owned(),
        )
        .await);
    }

    if let Ok((200, Some(inst))) = get_json(client, &format!("{base}/api/v1/instance")).await {
        if inst.is_object() {
            return Err((
                Some("nodus-api".to_owned()),
                "detected nodus-api instead of nodus-feed".to_owned(),
            ));
        }
    }

    let contract = meta
        .get("contract")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    Ok(("nodus-feed", format!("ready (contract {contract})")))
}

async fn probe_web(
    client: &reqwest::Client,
    base: &str,
) -> Result<(&'static str, String), (Option<String>, String)> {
    let (health_code, health_json) = get_json(client, &format!("{base}/healthz"))
        .await
        .map_err(|e| (None, format!("cannot reach nodus-web: {e}")))?;
    let is_ok = health_code == 200
        && health_json
            .as_ref()
            .and_then(|v| v.get("status"))
            .and_then(Value::as_str)
            == Some("ok");
    if !is_ok {
        return Err(mismatch_error(
            client,
            base,
            "nodus-web",
            format!("nodus-web /healthz did not return ok JSON (HTTP {health_code})"),
        )
        .await);
    }

    let sw = client
        .get(format!("{base}/sw.js"))
        .send()
        .await
        .map_err(|e| (None, format!("cannot fetch nodus-web /sw.js: {e}")))?;
    let is_js = sw
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("javascript"));
    if sw.status().as_u16() != 200 || !is_js {
        return Err(mismatch_error(
            client,
            base,
            "nodus-web",
            format!(
                "expected JavaScript at /sw.js (got HTTP {})",
                sw.status().as_u16()
            ),
        )
        .await);
    }

    Ok(("nodus-web", "web shell verified".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use tokio::net::TcpListener;

    async fn spawn_http(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    fn fake_api_router() -> Router {
        Router::new()
            .route("/readyz", get(|| async { "ok" }))
            .route("/healthz", get(|| async { "ok" }))
            .route(
                "/api/v1/meta",
                get(|| async {
                    Json(json!({
                        "api": "1",
                        "contract": "1.0",
                        "features": ["feed_accounts", "sync_token", "extensions"]
                    }))
                }),
            )
            .route(
                "/api/v1/instance",
                get(|| async { Json(json!({ "uri": "nodus.test" })) }),
            )
    }

    fn fake_feed_router() -> Router {
        Router::new()
            .route(
                "/readyz",
                get(|| async { Json(json!({ "status": "ok", "database": true })) }),
            )
            .route(
                "/api/v1/meta",
                get(|| async {
                    Json(json!({
                        "api": "1",
                        "contract": "1.0",
                        "features": ["feed_accounts", "events", "sync_token"]
                    }))
                }),
            )
    }

    fn fake_media_router() -> Router {
        Router::new().route(
            "/media/openapi.json",
            get(|| async {
                Json(json!({
                    "openapi": "3.1.0",
                    "paths": {
                        "/media/{id}": {},
                        "/media/default-avatar.png": {}
                    }
                }))
            }),
        )
    }

    fn fake_web_router() -> Router {
        Router::new()
            .route(
                "/healthz",
                get(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/sw.js",
                get(|| async { ([(CONTENT_TYPE, "text/javascript")], "// sw") }),
            )
    }

    #[tokio::test]
    async fn verifies_each_http_service_type_and_rejects_cross_type_mismatch() {
        let api_url = spawn_http(fake_api_router()).await;
        let feed_url = spawn_http(fake_feed_router()).await;
        let media_url = spawn_http(fake_media_router()).await;
        let web_url = spawn_http(fake_web_router()).await;

        let mut ok_cfg = Config::default();
        ok_cfg.services.api.managed = false;
        ok_cfg.services.api.external_url = api_url.clone();
        ok_cfg.services.feed.managed = false;
        ok_cfg.services.feed.external_url = feed_url.clone();
        ok_cfg.services.media.managed = false;
        ok_cfg.services.media.external_url = media_url.clone();
        ok_cfg.services.web.managed = false;
        ok_cfg.services.web.external_url = web_url.clone();

        let report = run(&ok_cfg).await;
        assert!(report.ready, "expected ready, got: {report:?}");
        for (role, expected_type) in [
            ("api", "nodus-api"),
            ("feed", "nodus-feed"),
            ("media", "nodus-media"),
            ("web", "nodus-web"),
        ] {
            let check = report.checks.iter().find(|c| c.role == role).unwrap();
            assert_eq!(check.status, "ok");
            assert_eq!(check.detected_type.as_deref(), Some(expected_type));
        }

        // Cross-type: point api at feed, media at api, feed at api, web at media.
        let mut wrong = Config::default();
        wrong.services.api.managed = false;
        wrong.services.api.external_url = feed_url;
        wrong.services.media.managed = false;
        wrong.services.media.external_url = api_url.clone();
        wrong.services.feed.managed = false;
        wrong.services.feed.external_url = api_url;
        wrong.services.web.managed = false;
        wrong.services.web.external_url = media_url;

        let bad = run(&wrong).await;
        assert!(!bad.ready);
        let api_check = bad.checks.iter().find(|c| c.role == "api").unwrap();
        assert_eq!(api_check.status, "error");
        assert!(api_check.detail.contains("nodus-feed"));

        let media_check = bad.checks.iter().find(|c| c.role == "media").unwrap();
        assert_eq!(media_check.status, "error");
        assert!(media_check.detail.contains("nodus-api"));

        let feed_check = bad.checks.iter().find(|c| c.role == "feed").unwrap();
        assert_eq!(feed_check.status, "error");
        assert!(feed_check.detail.contains("nodus-api"));
    }

    async fn spawn_mock_pg(ssl_reply: u8, backend_resp: Vec<u8>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut head = [0u8; 8];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head == build_ssl_request() {
                    let _ = sock.write_all(&[ssl_reply]).await;
                    if ssl_reply == b'S' {
                        continue;
                    }
                    if ssl_reply != b'N' {
                        return;
                    }
                    let mut len_buf = [0u8; 4];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut rest = vec![0u8; len.saturating_sub(4)];
                    let _ = sock.read_exact(&mut rest).await;
                } else {
                    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
                    let mut rest = vec![0u8; len.saturating_sub(8)];
                    let _ = sock.read_exact(&mut rest).await;
                }
                let _ = sock.write_all(&backend_resp).await;
                return;
            }
        });
        port
    }

    fn pg_auth_ok(code: u32) -> Vec<u8> {
        let mut msg = vec![b'R', 0, 0, 0, 8];
        msg.extend_from_slice(&code.to_be_bytes());
        msg
    }

    fn pg_error(sqlstate: &str, text: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(b'C');
        body.extend_from_slice(sqlstate.as_bytes());
        body.push(0);
        body.push(b'M');
        body.extend_from_slice(text.as_bytes());
        body.push(0);
        body.push(0);
        let len = (4 + body.len()) as u32;
        let mut msg = vec![b'E'];
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(&body);
        msg
    }

    #[tokio::test]
    async fn postgres_probe_handles_ssl_auth_errors_and_wrong_protocol() {
        // 'N' reply with SASL auth -> OK under prefer, FAIL under require.
        let port = spawn_mock_pg(b'N', pg_auth_ok(10)).await;
        let pg = ExternalPostgres {
            host: "127.0.0.1".into(),
            port,
            database: "nodus".into(),
            username: "nodus".into(),
            password: "pw".into(),
            ssl_mode: "prefer".into(),
        };
        let check = probe_postgres(&pg).await;
        assert_eq!(check.status, "ok", "got: {check:?}");
        assert_eq!(check.detected_type.as_deref(), Some("postgresql"));

        let port_req = spawn_mock_pg(b'N', pg_auth_ok(10)).await;
        let pg_req = ExternalPostgres {
            port: port_req,
            ssl_mode: "require".into(),
            ..pg.clone()
        };
        let check = probe_postgres(&pg_req).await;
        assert_eq!(check.status, "error");
        assert!(check.detail.contains("does not support TLS"));

        // 'S' reply with require -> OK.
        let port_tls = spawn_mock_pg(b'S', Vec::new()).await;
        let pg_tls = ExternalPostgres {
            port: port_tls,
            ssl_mode: "require".into(),
            ..pg.clone()
        };
        assert_eq!(probe_postgres(&pg_tls).await.status, "ok");

        // ErrorResponse 3D000 -> missing database.
        let port_err =
            spawn_mock_pg(b'N', pg_error("3D000", "database \"nodus\" does not exist")).await;
        let pg_err = ExternalPostgres {
            port: port_err,
            ssl_mode: "disable".into(),
            ..pg.clone()
        };
        let check = probe_postgres(&pg_err).await;
        assert_eq!(check.status, "error");
        assert!(check.detail.contains("3D000"));

        // Non-PostgreSQL banner (e.g. HTTP/SSH) -> type mismatch error.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.0\r\n").await;
            }
        });
        let pg_bad = ExternalPostgres {
            port: bad_port,
            ssl_mode: "prefer".into(),
            ..pg
        };
        let check = probe_postgres(&pg_bad).await;
        assert_eq!(check.status, "error");
        assert!(check.detail.contains("does not speak PostgreSQL"));
    }

    #[tokio::test]
    async fn incomplete_deployment_blocks_preflight() {
        let mut cfg = Config::default();
        cfg.services.api.managed = false;
        let report = run(&cfg).await;
        assert!(!report.ready);
        assert!(report
            .blocking_errors
            .iter()
            .any(|e| e.contains("api is unmanaged")));
    }

    #[tokio::test]
    async fn unmanaged_worker_without_url_emits_warning_not_error() {
        let mut cfg = Config::default();
        cfg.services.scan.managed = false;
        cfg.services.caddy.managed = false;
        let report = run(&cfg).await;
        assert!(report.ready, "got: {report:?}");
        assert!(report.warnings.iter().any(|w| w.contains("scan")));
        assert!(report.warnings.iter().any(|w| w.contains("caddy")));
    }
}
