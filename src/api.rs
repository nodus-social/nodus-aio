//! HTTP interface of the master container: the browser wizard plus its JSON API.
//!
//! Authentication mirrors the Nextcloud AIO interface: the first boot generates a
//! passphrase, prints it once to the container log and stores it in the state volume.
//! Unlocking exchanges it for an HttpOnly session cookie kept in memory.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::config::{ConfigUpdate, StateFiles};
use crate::docker::Docker;
use crate::preflight;
use crate::self_manage;
use crate::stack::{self, StackError};

const COOKIE_NAME: &str = "nodus_aio_session";
const INDEX_HTML: &str = include_str!("../assets/index.html");

#[derive(Clone)]
pub struct AppState {
    pub files: Arc<RwLock<StateFiles>>,
    pub sessions: Arc<Mutex<HashSet<String>>>,
    pub operation: Arc<Mutex<()>>,
    pub docker: Docker,
    pub socket: PathBuf,
}

impl AppState {
    pub fn new(files: StateFiles, docker: Docker, socket: PathBuf) -> Self {
        Self {
            files: Arc::new(RwLock::new(files)),
            sessions: Arc::new(Mutex::new(HashSet::new())),
            operation: Arc::new(Mutex::new(())),
            docker,
            socket,
        }
    }
}

pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }

    fn from_stack(error: StackError) -> Response {
        match error {
            StackError::Preflight(report) => {
                let message = if report.blocking_errors.is_empty() {
                    "deployment preflight checks failed".to_owned()
                } else {
                    format!(
                        "deployment preflight failed: {}",
                        report.blocking_errors.join("; ")
                    )
                };
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": message, "preflight": report })),
                )
                    .into_response()
            }
            StackError::Other(msg) => ApiError::internal(msg).into_response(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/status", get(status))
        .route("/config", post(save_config))
        .route("/preflight", post(run_preflight))
        .route("/stack/start", post(start_stack))
        .route("/stack/stop", post(stop_stack))
        .route("/stack/update", post(update_stack))
        .route("/master/restart", post(restart_master))
        .route("/master/update", post(update_master))
        .route("/logs/{role}", get(logs))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/unlock", post(unlock))
        .route("/api/lock", post(lock))
        .nest("/api", protected)
        .fallback(not_found)
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

async fn not_found() -> ApiError {
    ApiError {
        status: StatusCode::NOT_FOUND,
        message: "not found".into(),
    }
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    cookie.split(';').find_map(|part| {
        let part = part.trim();
        let value = part.strip_prefix(&format!("{COOKIE_NAME}="))?;
        Some(value.to_owned())
    })
}

fn session_cookie(token: &str, secure: bool) -> String {
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/{}",
        if secure { "; Secure" } else { "" }
    )
}

fn same_secret(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut diff = a.len() ^ b.len();
    let max = a.len().max(b.len());
    for i in 0..max {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

async fn require_session(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let allowed = match cookie_token(request.headers()) {
        Some(token) => state.sessions.lock().await.contains(&token),
        None => false,
    };
    if allowed {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "locked", "locked": true })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct UnlockRequest {
    passphrase: String,
}

async fn unlock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UnlockRequest>,
) -> Result<Response, ApiError> {
    let expected = state.files.read().await.passphrase.clone();
    if !same_secret(body.passphrase.trim(), &expected) {
        return Err(ApiError {
            status: StatusCode::UNAUTHORIZED,
            message: "wrong passphrase".into(),
        });
    }
    let token = Uuid::new_v4().simple().to_string();
    {
        let mut sessions = state.sessions.lock().await;
        if sessions.len() >= 64 {
            sessions.clear();
        }
        sessions.insert(token.clone());
    }
    let secure = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
    let cookie = session_cookie(&token, secure);
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response())
}

async fn lock(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_token(&headers) {
        state.sessions.lock().await.remove(&token);
    }
    let cookie = format!("{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    ([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response()
}

async fn status_view(state: &AppState) -> serde_json::Value {
    let files = state.files.read().await.clone();
    let (containers, docker_error) = match stack::status(&state.docker).await {
        Ok(containers) => (containers, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let any_running = containers.iter().any(|c| c.state == "running");
    let any_present = !containers.is_empty();
    let stack_state = if any_running {
        "running"
    } else if any_present {
        "stopped"
    } else {
        "absent"
    };
    let master = self_manage::master_status(&state.docker, &files.config).await;
    let services: Vec<serde_json::Value> = files
        .config
        .services
        .all_roles()
        .into_iter()
        .map(|(role, svc)| {
            let mode = if svc.managed { "managed" } else { "unmanaged" };
            let target = if svc.managed {
                None
            } else if role == "postgres" {
                let host = files.config.external_postgres.host.trim();
                if host.is_empty() {
                    None
                } else {
                    Some(format!(
                        "{}:{}",
                        crate::config::format_host_for_url(host),
                        files.config.external_postgres.port
                    ))
                }
            } else if svc.external_url.trim().is_empty() {
                None
            } else {
                Some(svc.external_url.trim().to_owned())
            };
            json!({
                "role": role,
                "managed": svc.managed,
                "mode": mode,
                "target": target,
            })
        })
        .collect();
    json!({
        "locked": false,
        "version": env!("CARGO_PKG_VERSION"),
        "passphrase_file": format!("{}/passphrase", files.dir.display()),
        "config": files.config.redacted(),
        "services": services,
        "master": master,
        "containers": containers,
        "stack": stack_state,
        "stack_revision": stack::STACK_REVISION,
        "outdated_stack": stack::is_stack_outdated(&containers),
        "docker_error": docker_error,
    })
}

async fn status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(status_view(&state).await)
}

async fn save_config(
    State(state): State<AppState>,
    Json(update): Json<ConfigUpdate>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _guard = state.operation.lock().await;
    let mut files = state.files.write().await;
    let previous = files.config.clone();
    let candidate = update.apply(&previous);
    candidate.validate().map_err(ApiError::bad_request)?;
    files
        .save_config(&candidate)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    files.config = candidate;
    let view = files.config.redacted();
    drop(files);
    Ok(Json(json!({ "ok": true, "config": view })))
}

async fn run_preflight(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let previous = state.files.read().await.config.clone();
    let trimmed = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect::<Vec<_>>();
    let candidate = if trimmed.is_empty() || trimmed == b"{}" {
        previous
    } else {
        let update: ConfigUpdate = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid config payload: {e}")))?;
        update.apply(&previous)
    };
    let report = preflight::run(&candidate).await;
    Ok(Json(
        serde_json::to_value(report).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

async fn start_stack(State(state): State<AppState>) -> Response {
    let _guard = state.operation.lock().await;
    let files = state.files.read().await.clone();
    if let Err(error) = stack::start(&state.docker, &files.config, &files).await {
        return ApiError::from_stack(error);
    }
    Json(json!({ "ok": true, "status": status_view(&state).await })).into_response()
}

async fn stop_stack(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let _guard = state.operation.lock().await;
    stack::stop(&state.docker)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(
        json!({ "ok": true, "status": status_view(&state).await }),
    ))
}

async fn update_stack(State(state): State<AppState>) -> Response {
    let _guard = state.operation.lock().await;
    let files = state.files.read().await.clone();
    let restarted = match stack::update(&state.docker, &files.config, &files).await {
        Ok(restarted) => restarted,
        Err(error) => return ApiError::from_stack(error),
    };
    Json(json!({
        "ok": true,
        "restarted": restarted,
        "status": status_view(&state).await,
    }))
    .into_response()
}

async fn replace_master(state: AppState, pull_new_image: bool) -> Result<Response, ApiError> {
    let _guard = state.operation.lock().await;
    let config = state.files.read().await.config.clone();
    if !config.allow_master_self_update {
        return Err(ApiError::forbidden(
            "master self-update is disabled in configuration",
        ));
    }
    let image =
        self_manage::trigger_self_replace(&state.docker, &state.socket, &config, pull_new_image)
            .await
            .map_err(ApiError::internal)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "ok": true, "restarting": true, "image": image })),
    )
        .into_response())
}

async fn restart_master(State(state): State<AppState>) -> Result<Response, ApiError> {
    replace_master(state, false).await
}

async fn update_master(State(state): State<AppState>) -> Result<Response, ApiError> {
    replace_master(state, true).await
}

async fn logs(
    State(state): State<AppState>,
    Path(role): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !stack::is_known_role(&role) {
        return Err(ApiError::bad_request(format!("unknown service: {role}")));
    }
    let tail = query
        .get("tail")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(200);
    let text = state
        .docker
        .logs(&stack::container_name(&role), tail.clamp(1, 2000))
        .await
        .map_err(|error| ApiError::internal(error.to_string()))?;
    Ok(Json(json!({ "role": role, "logs": text })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookie_is_strict_and_secure_only_when_asked() {
        let plain = session_cookie("tok", false);
        assert_eq!(
            plain,
            "nodus_aio_session=tok; HttpOnly; SameSite=Strict; Path=/"
        );
        let secure = session_cookie("tok", true);
        assert!(secure.ends_with("Path=/; Secure"));
    }
}
