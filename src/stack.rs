//! Orchestration of the sibling Nodus containers.
//!
//! The master creates one container per role on the private `nodus-aio-net` bridge:
//! Postgres, the six backend binaries, the web shell and Caddy. Only Caddy publishes host
//! ports; the services and the shell meet Caddy on Unix sockets in the shared
//! `nodus-aio-sockets` volume at `/var/run/app` (and reach each other's telemetry sockets
//! through the same directory).

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::{
    caddy_internal_ports, normalize_http_url, render_caddyfile, Config, StateFiles,
    CADDY_CONFIG_DIR, SOCKET_DIR,
};
use crate::docker::{ContainerInfo, Docker, DockerError};
use crate::preflight::{self, PreflightReport};

#[derive(Debug)]
pub enum StackError {
    Preflight(PreflightReport),
    Other(String),
}

impl std::fmt::Display for StackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StackError::Preflight(report) => {
                if report.blocking_errors.is_empty() {
                    f.write_str("deployment preflight checks failed")
                } else {
                    write!(
                        f,
                        "deployment preflight failed: {}",
                        report.blocking_errors.join("; ")
                    )
                }
            }
            StackError::Other(msg) => f.write_str(msg),
        }
    }
}

impl From<String> for StackError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}

pub const NETWORK: &str = "nodus-aio-net";

pub const ROLES: [&str; 9] = [
    "postgres", "api", "media", "feed", "scan", "prune", "calc", "web", "caddy",
];

/// Revision of the container layout the master creates. Containers labelled with an
/// older or missing revision predate the current architecture (for example the single
/// umbrella image) and are replaced on start/update.
pub const STACK_REVISION: &str = "per-role-v1";

pub const BACKEND_ROLES: [&str; 6] = ["api", "media", "feed", "scan", "prune", "calc"];

const CADDYFILE_TEMPLATE: &str = include_str!("../assets/Caddyfile.template");

/// Container name for a role. Master and sibling names share the `nodus-aio-` prefix.
pub fn container_name(role: &str) -> String {
    format!("nodus-aio-{role}")
}

pub fn is_known_role(role: &str) -> bool {
    ROLES.contains(&role)
}

fn role_order(role: &str) -> usize {
    ROLES.iter().position(|r| *r == role).unwrap_or(ROLES.len())
}

fn telemetry(config: &Config) -> String {
    let mut entries = Vec::new();
    for (role, socket_name) in [
        ("media", "media-telemetry.sock"),
        ("feed", "feed-telemetry.sock"),
        ("scan", "scan.sock"),
        ("prune", "prune.sock"),
        ("calc", "calc.sock"),
    ] {
        if config.services.is_managed(role) {
            entries.push(format!("{role}=unix:{SOCKET_DIR}/{socket_name}"));
        } else {
            let ext = config.services.external_url(role);
            if !ext.is_empty() {
                entries.push(format!("{role}={ext}"));
            }
        }
    }
    entries.join(",")
}

fn database_url(config: &Config, secrets: &StateFiles) -> String {
    config.database_url(secrets)
}

fn common_env(config: &Config, secrets: &StateFiles) -> Vec<String> {
    let mut env = vec![
        format!("NODUS_DOMAIN={}", config.domain),
        format!("NODUS_BASE_URL={}", config.base_url),
        format!("NODUS_TITLE={}", config.title),
        format!("NODUS_DESCRIPTION={}", config.description),
        format!("NODUS_CONTACT_EMAIL={}", config.contact_email),
        format!(
            "NODUS_AUTH_SECURE_COOKIES={}",
            if config.auth_secure_cookies {
                "true"
            } else {
                "false"
            }
        ),
        format!("NODUS_DATABASE_URL={}", database_url(config, secrets)),
    ];
    let tele = telemetry(config);
    if !tele.is_empty() {
        env.push(format!("NODUS_TELEMETRY={tele}"));
    }
    env.push("NODUS_MEDIA_DIR=/var/lib/nodus/media".to_owned());
    env.push("NODUS_MEDIA_VARIANTS_DIR=/var/lib/nodus/media/variants".to_owned());
    env.push("RUST_LOG=info".to_owned());
    env
}

/// Bootstrap credentials go only to the API role: several roles provisioning the same
/// account at once would race the unique local-username index. Config validation requires
/// all three or none, so the API never sees a partial triple.
fn push_bootstrap_env(env: &mut Vec<String>, config: &Config) {
    let email = config.bootstrap_email.trim();
    let username = config.bootstrap_username.trim();
    let password = config.bootstrap_password.trim();
    if email.is_empty() || username.is_empty() || password.is_empty() {
        return;
    }
    env.push(format!("NODUS_BOOTSTRAP_EMAIL={email}"));
    env.push(format!("NODUS_BOOTSTRAP_USERNAME={username}"));
    env.push(format!("NODUS_BOOTSTRAP_PASSWORD={password}"));
}

type ContainerParts = (
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Option<String>,
    Option<Value>,
    Vec<(String, String)>,
);

/// Builds the Docker create payload for one role. Pure so tests can inspect it without a daemon.
pub fn container_spec(role: &str, config: &Config, secrets: &StateFiles) -> Value {
    let labels = json!({
        "nodus.aio.managed": "true",
        "nodus.aio.role": role,
        "nodus.aio.revision": STACK_REVISION,
    });
    let base_env = common_env(config, secrets);
    let web = config.web_image_ref();

    let parts: ContainerParts = match role {
        "postgres" => (
            config.postgres_image.clone(),
            Vec::new(),
            vec![
                "POSTGRES_USER=nodus".to_owned(),
                "POSTGRES_DB=nodus".to_owned(),
                format!("POSTGRES_PASSWORD={}", secrets.db_password),
            ],
            vec![format!(
                "{}:/var/lib/postgresql/data",
                config.postgres_volume
            )],
            None,
            Some(json!({
                "Test": ["CMD-SHELL", "pg_isready -U nodus -d nodus"],
                "Interval": 5_000_000_000u64,
                "Timeout": 5_000_000_000u64,
                "Retries": 24,
                "StartPeriod": 5_000_000_000u64,
            })),
            Vec::new(),
        ),
        "api" => (
            config.backend_image_ref("api"),
            vec!["nodus-api".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=api".to_owned());
                e.push(format!("NODUS_BIND=unix:{SOCKET_DIR}/api.sock"));
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/api-telemetry.sock"
                ));
                push_bootstrap_env(&mut e, config);
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "media" => (
            config.backend_image_ref("media"),
            vec!["nodus-media".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=media".to_owned());
                e.push(format!("NODUS_BIND=unix:{SOCKET_DIR}/media.sock"));
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/media-telemetry.sock"
                ));
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "feed" => (
            config.backend_image_ref("feed"),
            vec!["nodus-feed".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=feed".to_owned());
                e.push(format!("NODUS_BIND=unix:{SOCKET_DIR}/feed.sock"));
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/feed-telemetry.sock"
                ));
                e.push(format!("TOKEN_ENC_KEY={}", secrets.token_enc_key));
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "scan" => (
            config.backend_image_ref("scan"),
            vec!["nodus-scan".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=scan".to_owned());
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/scan.sock"
                ));
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "prune" => (
            config.backend_image_ref("prune"),
            vec!["nodus-prune".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=prune".to_owned());
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/prune.sock"
                ));
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "calc" => (
            config.backend_image_ref("calc"),
            vec!["nodus-calc".to_owned()],
            {
                let mut e = base_env.clone();
                e.push("NODUS_NODE_NAME=calc".to_owned());
                e.push(format!(
                    "NODUS_TELEMETRY_SOCKET=unix:{SOCKET_DIR}/calc.sock"
                ));
                e.push(format!("TOKEN_ENC_KEY={}", secrets.token_enc_key));
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "web" => (
            web,
            vec!["nodus-web-server".to_owned()],
            {
                let mut e = vec![
                    format!("NODUS_DOMAIN={}", config.domain),
                    format!("NODUS_BASE_URL={}", config.base_url),
                    format!("NODUS_TITLE={}", config.title),
                    format!("NODUS_DESCRIPTION={}", config.description),
                    format!("NODUS_CONTACT_EMAIL={}", config.contact_email),
                    format!(
                        "NODUS_AUTH_SECURE_COOKIES={}",
                        if config.auth_secure_cookies {
                            "true"
                        } else {
                            "false"
                        }
                    ),
                    format!("NODUS_INSTANCE_HOST={}", config.domain),
                    format!("NODUS_LISTEN=unix:{SOCKET_DIR}/shell.sock"),
                    format!("NODUS_AIO_URL=unix:{SOCKET_DIR}/aio.sock"),
                    "NODUS_ASSET_DIR=/srv/nodus".to_owned(),
                    "NODUS_SESSIONS=/var/lib/nodus/sessions.json".to_owned(),
                    "RUST_LOG=info".to_owned(),
                ];
                if !config.services.api.managed {
                    let ext_api = config.services.external_url("api");
                    if !ext_api.is_empty() {
                        e.push(format!("NODUS_HYDRATE_URL={}", normalize_http_url(ext_api)));
                    }
                }
                e
            },
            vec![
                format!("{}:/var/lib/nodus", config.data_volume),
                format!("{}:{SOCKET_DIR}", config.sockets_volume),
            ],
            None,
            None,
            Vec::new(),
        ),
        "caddy" => {
            let (http_internal, https_internal) = caddy_internal_ports(config);
            let mut port_map = vec![(http_internal.to_string(), config.http_port.to_string())];
            if let Some(https_internal) = https_internal {
                port_map.push((https_internal.to_string(), config.https_port.to_string()));
            }
            (
                web,
                vec![
                    "/usr/bin/caddy".to_owned(),
                    "run".to_owned(),
                    "--config".to_owned(),
                    "/etc/caddy/Caddyfile".to_owned(),
                    "--adapter".to_owned(),
                    "caddyfile".to_owned(),
                ],
                Vec::new(),
                vec![
                    format!("{}:/etc/caddy:ro", config.caddy_volume),
                    format!("{}:{SOCKET_DIR}", config.sockets_volume),
                    format!("{}:/var/lib/nodus/caddy", config.caddy_data_volume),
                ],
                // The web image runs as uid 10001; Caddy needs to bind 80/443 in auto
                // TLS mode (and the standard ports on the container network).
                Some("0:0".to_owned()),
                None,
                port_map,
            )
        }
        _ => unreachable!("role validated before container_spec"),
    };
    let (image, cmd, env, binds, user, healthcheck, ports) = parts;

    let exposed: serde_json::Map<String, Value> = ports
        .iter()
        .map(|(internal, _)| (format!("{internal}/tcp"), json!({})))
        .collect();
    let port_bindings: serde_json::Map<String, Value> = ports
        .iter()
        .map(|(internal, host)| {
            (
                format!("{internal}/tcp"),
                json!([{ "HostIp": "0.0.0.0", "HostPort": host }]),
            )
        })
        .collect();

    let mut body = json!({
        "Image": image,
        "Labels": labels,
        "Env": env,
        "HostConfig": {
            "Binds": binds,
            "NetworkMode": NETWORK,
            "RestartPolicy": { "Name": "no" },
            "PortBindings": port_bindings,
        },
    });
    if !cmd.is_empty() {
        body["Cmd"] = json!(cmd);
    }
    if let Some(user) = user {
        body["User"] = json!(user);
    }
    if let Some(healthcheck) = healthcheck {
        body["Healthcheck"] = healthcheck;
    }
    if !exposed.is_empty() {
        body["ExposedPorts"] = Value::Object(exposed);
    }
    body
}

fn write_caddyfile(config: &Config) -> Result<(), String> {
    let rendered = render_caddyfile(CADDYFILE_TEMPLATE, config)?;
    std::fs::create_dir_all(CADDY_CONFIG_DIR)
        .map_err(|e| format!("create {CADDY_CONFIG_DIR}: {e}"))?;
    std::fs::write(Path::new(CADDY_CONFIG_DIR).join("Caddyfile"), rendered)
        .map_err(|e| format!("write Caddyfile: {e}"))?;
    Ok(())
}

/// Names of every container the master acts on: the known role names in reverse role
/// order followed by any other managed containers (legacy or outdated generations),
/// deduplicated.
async fn managed_container_names(docker: &Docker) -> Result<Vec<String>, DockerError> {
    let mut names = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for role in ROLES.iter().rev() {
        let name = container_name(role);
        if seen.insert(name.clone()) {
            names.push(name);
        }
    }
    for container in docker.list_managed().await? {
        if !container.name.is_empty() && seen.insert(container.name.clone()) {
            names.push(container.name);
        }
    }
    Ok(names)
}

/// True when any managed container was created by an older stack revision (or lacks
/// the revision label entirely, as containers from the umbrella-image architecture do).
pub fn is_stack_outdated(containers: &[ContainerInfo]) -> bool {
    containers.iter().any(|c| c.revision != STACK_REVISION)
}

/// Removes every managed container, including legacy ones; force removal tolerates
/// running containers.
pub async fn remove_all(docker: &Docker) -> Result<(), DockerError> {
    for name in managed_container_names(docker).await? {
        docker.remove_container(&name).await?;
    }
    Ok(())
}

/// Removes stale Unix sockets left in the shared directory by killed containers. Called
/// only while (re)creating the stack, never on a master restart.
fn clear_stale_sockets() -> Result<(), String> {
    let dir = Path::new(SOCKET_DIR);
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("read {SOCKET_DIR}: {error}")),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {SOCKET_DIR}: {e}"))?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "sock") {
            std::fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Ensures the network and (when `config.auto_create_volumes` is enabled) every named
/// volume used by managed roles exist.
pub async fn ensure_prerequisites(docker: &Docker, config: &Config) -> Result<(), DockerError> {
    docker.ensure_network(NETWORK).await?;
    if config.auto_create_volumes {
        let mut volumes = vec![config.sockets_volume.as_str()];
        if config.services.any_backend_managed() || config.services.web.managed {
            volumes.push(config.data_volume.as_str());
        }
        if config.services.postgres.managed {
            volumes.push(config.postgres_volume.as_str());
        }
        if config.services.caddy.managed {
            volumes.push(config.caddy_volume.as_str());
            volumes.push(config.caddy_data_volume.as_str());
        }
        for volume in volumes {
            docker.ensure_volume(volume).await?;
        }
    }
    Ok(())
}

/// Pulls (or verifies local presence of) every image needed by managed roles.
pub async fn ensure_images(
    docker: &Docker,
    config: &Config,
    force_pull: bool,
) -> Result<(), DockerError> {
    let mut images = Vec::new();
    if config.services.postgres.managed {
        images.push(config.postgres_image.clone());
    }
    for role in BACKEND_ROLES {
        if config.services.is_managed(role) {
            images.push(config.backend_image_ref(role));
        }
    }
    if config.services.web.managed || config.services.caddy.managed {
        images.push(config.web_image_ref());
    }
    for image in images {
        if force_pull {
            docker.pull_image(&image).await?;
        } else {
            docker.ensure_image(&image).await?;
        }
    }
    Ok(())
}

async fn wait_for_postgres(docker: &Docker) -> Result<(), String> {
    let name = container_name("postgres");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        match docker.inspect_container(&name).await {
            Ok(Some(info)) => {
                if info.health.as_deref() == Some("healthy") {
                    return Ok(());
                }
                if info.state == "exited" || info.state == "dead" {
                    return Err("postgres container exited before becoming healthy".into());
                }
            }
            Ok(None) => return Err("postgres container disappeared while starting".into()),
            Err(error) => return Err(error.to_string()),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for postgres to become healthy".into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Starts the managed stack roles from `config`/`secrets` after verifying completeness
/// and probing every unmanaged external service. Never stops existing containers if
/// preflight fails.
pub async fn start(
    docker: &Docker,
    config: &Config,
    secrets: &StateFiles,
) -> Result<(), StackError> {
    config.validate().map_err(StackError::Other)?;
    let report = preflight::run(config).await;
    if !report.ready {
        return Err(StackError::Preflight(report));
    }
    if config.services.caddy.managed {
        write_caddyfile(config).map_err(StackError::Other)?;
    }
    ensure_prerequisites(docker, config)
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    ensure_images(docker, config, false)
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    remove_all(docker)
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    clear_stale_sockets().map_err(StackError::Other)?;

    // Postgres first when managed: every other role migrates/connects at boot.
    if config.services.postgres.managed {
        let postgres_name = container_name("postgres");
        let postgres_spec = container_spec("postgres", config, secrets);
        docker
            .create_container(&postgres_name, &postgres_spec)
            .await
            .map_err(|e| StackError::Other(format!("create postgres: {e}")))?;
        docker
            .start_container(&postgres_name)
            .await
            .map_err(|e| StackError::Other(format!("start postgres: {e}")))?;
        wait_for_postgres(docker).await.map_err(StackError::Other)?;
    }

    for role in [
        "api", "media", "feed", "scan", "prune", "calc", "web", "caddy",
    ] {
        if !config.services.is_managed(role) {
            continue;
        }
        let name = container_name(role);
        let spec = container_spec(role, config, secrets);
        docker
            .create_container(&name, &spec)
            .await
            .map_err(|e| StackError::Other(format!("create {role}: {e}")))?;
        docker
            .start_container(&name)
            .await
            .map_err(|e| StackError::Other(format!("start {role}: {e}")))?;
    }
    Ok(())
}

pub async fn stop(docker: &Docker) -> Result<(), String> {
    for name in managed_container_names(docker)
        .await
        .map_err(|e| e.to_string())?
    {
        docker
            .stop_container(&name)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Pulls fresh images for managed roles and restarts the stack if it was running or any
/// existing managed container predates `STACK_REVISION`. Fails before pulling/stopping
/// if preflight detects an incomplete deployment or unreachable external service.
pub async fn update(
    docker: &Docker,
    config: &Config,
    secrets: &StateFiles,
) -> Result<bool, StackError> {
    config.validate().map_err(StackError::Other)?;
    let report = preflight::run(config).await;
    if !report.ready {
        return Err(StackError::Preflight(report));
    }
    ensure_prerequisites(docker, config)
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    ensure_images(docker, config, true)
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    let containers = docker
        .list_managed()
        .await
        .map_err(|e| StackError::Other(e.to_string()))?;
    let running = containers.iter().any(|c| c.state == "running");
    let restart = running || is_stack_outdated(&containers);
    if restart {
        start(docker, config, secrets).await?;
    }
    Ok(restart)
}

pub async fn status(docker: &Docker) -> Result<Vec<ContainerInfo>, String> {
    let mut containers = docker.list_managed().await.map_err(|e| e.to_string())?;
    containers.sort_by_key(|c| role_order(&c.role));
    Ok(containers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> StateFiles {
        StateFiles {
            dir: std::path::PathBuf::from("/tmp/nodus-aio-test"),
            config: Config::default(),
            passphrase: "pass".into(),
            db_password: "p/w@d".into(),
            token_enc_key: "key".into(),
            passphrase_created: false,
        }
    }

    #[test]
    fn api_spec_uses_shared_sockets_and_encoded_database_url() {
        let config = Config::default();
        let secrets = state();
        let spec = container_spec("api", &config, &secrets);
        let env = spec["Env"].as_array().unwrap();
        assert!(env
            .iter()
            .any(|v| v == "NODUS_BIND=unix:/var/run/app/api.sock"));
        assert!(env
            .iter()
            .any(|v| v
                == "NODUS_DATABASE_URL=postgres://nodus:p%2Fw%40d@nodus-aio-postgres:5432/nodus"));
        let binds = spec["HostConfig"]["Binds"].as_array().unwrap();
        assert!(binds.iter().any(|v| v == "nodus-aio-sockets:/var/run/app"));
        assert_eq!(spec["HostConfig"]["NetworkMode"], NETWORK);
    }

    #[test]
    fn bootstrap_credentials_only_reach_api() {
        let config = Config {
            bootstrap_email: "admin@example.test".into(),
            bootstrap_username: "admin".into(),
            bootstrap_password: "hunter2".into(),
            ..Config::default()
        };
        let secrets = state();
        let api = container_spec("api", &config, &secrets);
        let web = container_spec("web", &config, &secrets);
        assert!(api["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "NODUS_BOOTSTRAP_USERNAME=admin"));
        assert!(!web["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("NODUS_BOOTSTRAP_")));
    }

    #[test]
    fn backend_roles_use_role_specific_images() {
        let config = Config {
            backend_image: "registry.example/nodus/backend".into(),
            image_tag: "v1.2.3".into(),
            ..Config::default()
        };
        let secrets = state();
        for role in BACKEND_ROLES {
            let spec = container_spec(role, &config, &secrets);
            assert_eq!(
                spec["Image"],
                format!("registry.example/nodus/backend-{role}:v1.2.3")
            );
        }
        assert_eq!(
            container_spec("postgres", &config, &secrets)["Image"],
            "postgres:15-bookworm"
        );
        assert_eq!(
            container_spec("web", &config, &secrets)["Image"],
            "ghcr.io/nodus-social/nodus-web:v1.2.3"
        );
        assert_eq!(
            container_spec("caddy", &config, &secrets)["Image"],
            "ghcr.io/nodus-social/nodus-web:v1.2.3"
        );
    }

    #[test]
    fn every_role_is_labelled_with_the_current_revision() {
        let config = Config::default();
        let secrets = state();
        for role in ROLES {
            let spec = container_spec(role, &config, &secrets);
            let labels = spec["Labels"].as_object().unwrap();
            assert_eq!(labels["nodus.aio.managed"], "true");
            assert_eq!(labels["nodus.aio.role"], role);
            assert_eq!(labels["nodus.aio.revision"], STACK_REVISION);
        }
    }

    fn container(role: &str, revision: &str) -> ContainerInfo {
        ContainerInfo {
            name: container_name(role),
            role: role.to_owned(),
            revision: revision.to_owned(),
            image: "image:tag".to_owned(),
            state: "running".to_owned(),
            status: "Up".to_owned(),
            health: None,
        }
    }

    #[test]
    fn stack_is_outdated_when_a_container_lacks_the_current_revision() {
        assert!(!is_stack_outdated(&[]));
        assert!(!is_stack_outdated(&[
            container("postgres", STACK_REVISION),
            container("api", STACK_REVISION),
        ]));
        // Containers from the previous umbrella-image architecture have no revision label.
        assert!(is_stack_outdated(&[
            container("postgres", STACK_REVISION),
            container("legacy", ""),
        ]));
        assert!(is_stack_outdated(&[container("api", "per-role-v0")]));
    }

    #[test]
    fn caddy_publishes_the_configured_host_port() {
        let config = Config {
            http_port: 8081,
            ..Config::default()
        };
        let secrets = state();
        let caddy = container_spec("caddy", &config, &secrets);
        assert_eq!(
            caddy["HostConfig"]["PortBindings"]["8080/tcp"][0]["HostPort"],
            "8081"
        );
        assert_eq!(caddy["User"], "0:0");
    }

    #[test]
    fn auto_tls_publishes_80_and_443() {
        let config = Config {
            domain: "nodus.example".into(),
            tls_mode: crate::config::TlsMode::Auto,
            http_port: 80,
            https_port: 443,
            ..Config::default()
        };
        let secrets = state();
        let caddy = container_spec("caddy", &config, &secrets);
        assert_eq!(
            caddy["HostConfig"]["PortBindings"]["443/tcp"][0]["HostPort"],
            "443"
        );
    }

    #[test]
    fn web_spec_points_to_private_aio_socket_and_uses_custom_volumes() {
        let config = Config {
            data_volume: "custom-data".into(),
            postgres_volume: "custom-pg".into(),
            sockets_volume: "custom-socks".into(),
            caddy_volume: "custom-caddy".into(),
            caddy_data_volume: "custom-caddy-data".into(),
            ..Config::default()
        };
        let secrets = state();

        let web = container_spec("web", &config, &secrets);
        assert!(web["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "NODUS_AIO_URL=unix:/var/run/app/aio.sock"));
        let web_binds = web["HostConfig"]["Binds"].as_array().unwrap();
        assert!(web_binds.iter().any(|v| v == "custom-data:/var/lib/nodus"));
        assert!(web_binds.iter().any(|v| v == "custom-socks:/var/run/app"));

        let pg = container_spec("postgres", &config, &secrets);
        assert_eq!(
            pg["HostConfig"]["Binds"],
            json!(["custom-pg:/var/lib/postgresql/data"])
        );

        let caddy = container_spec("caddy", &config, &secrets);
        assert_eq!(
            caddy["HostConfig"]["Binds"],
            json!([
                "custom-caddy:/etc/caddy:ro",
                "custom-socks:/var/run/app",
                "custom-caddy-data:/var/lib/nodus/caddy"
            ])
        );
    }

    #[test]
    fn unmanaged_postgres_and_api_wire_external_urls_and_filter_telemetry() {
        let mut config = Config::default();
        config.services.postgres.managed = false;
        config.external_postgres = crate::config::ExternalPostgres {
            host: "10.0.1.8".into(),
            port: 5432,
            database: "nodus_ext".into(),
            username: "nodus".into(),
            password: "secret".into(),
            ssl_mode: "require".into(),
        };
        config.services.api.managed = false;
        config.services.api.external_url = "10.0.1.18:3001".into();
        config.services.scan.managed = false;
        config.services.calc.managed = false;
        config.services.calc.external_url = "10.0.1.18:9099".into();

        let secrets = state();
        let web = container_spec("web", &config, &secrets);
        let web_env = web["Env"].as_array().unwrap();
        assert!(web_env
            .iter()
            .any(|v| v == "NODUS_HYDRATE_URL=http://10.0.1.18:3001"));

        let media = container_spec("media", &config, &secrets);
        let media_env = media["Env"].as_array().unwrap();
        assert!(media_env
            .iter()
            .any(|v| v == "NODUS_DATABASE_URL=postgres://nodus:secret@10.0.1.8:5432/nodus_ext?sslmode=require"));
        let tele = media_env
            .iter()
            .filter_map(|v| v.as_str())
            .find_map(|s| s.strip_prefix("NODUS_TELEMETRY="))
            .unwrap();
        assert!(tele.contains("media=unix:/var/run/app/media-telemetry.sock"));
        assert!(tele.contains("calc=10.0.1.18:9099"));
        assert!(!tele.contains("scan="));
    }

    #[tokio::test]
    async fn start_rejects_incomplete_deployment_without_touching_docker() {
        let docker = Docker::connect(Path::new("/nonexistent/docker.sock")).unwrap();
        let mut config = Config::default();
        config.services.postgres.managed = false;
        config.external_postgres.host = "".into();
        let secrets = state();
        let err = start(&docker, &config, &secrets).await.unwrap_err();
        assert!(matches!(err, StackError::Other(_)));
    }
}
