//! Self-bootstrap, self-restart, and self-update for the master container.
//!
//! Because a running container cannot replace itself directly, both volume bootstrapping
//! (when the master starts without its three named volumes mounted) and operator-triggered
//! restarts/updates spawn a short-lived `nodus-aio-updater` sibling container carrying a
//! serialized `ReplaceSpec`. The updater waits briefly for the HTTP response to flush,
//! optionally pulls the target image and ensures volumes, stops and removes the old master
//! container without removing volumes, and creates & starts the replacement with the
//! preserved configuration.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{
    validate_volume_name, Config, CADDY_CONFIG_DIR, DEFAULT_CADDY_VOLUME, DEFAULT_SOCKETS_VOLUME,
    DEFAULT_STATE_VOLUME, SOCKET_DIR, STATE_DIR,
};
use crate::docker::Docker;

pub const UPDATER_CONTAINER: &str = "nodus-aio-updater";
pub const REPLACE_SPEC_ENV: &str = "NODUS_AIO_REPLACE_SPEC";
pub const REQUIRED_MOUNT_TARGETS: [&str; 3] = [STATE_DIR, SOCKET_DIR, CADDY_CONFIG_DIR];

/// Instructions passed to the ephemeral `nodus-aio-updater` container.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReplaceSpec {
    pub target_name: String,
    pub target_id: String,
    pub image: String,
    pub pull_before_replace: bool,
    pub volumes_to_ensure: Vec<String>,
    pub create_body: Value,
}

/// Detects the master container's ID or name via `NODUS_AIO_MASTER_CONTAINER`, falling
/// back to `/etc/hostname`.
pub fn detect_self_id() -> Option<String> {
    if let Ok(value) = std::env::var("NODUS_AIO_MASTER_CONTAINER") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let hostname = std::fs::read_to_string("/etc/hostname").ok()?;
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn normalize_mount_path(path: &str) -> &str {
    if path == "/" {
        "/"
    } else {
        path.trim_end_matches('/')
    }
}

fn bind_target_path(bind: &str) -> Option<&str> {
    let mut parts = bind.split(':');
    let _src = parts.next()?;
    let dst = parts.next()?;
    if dst.is_empty() {
        None
    } else {
        Some(normalize_mount_path(dst))
    }
}

/// Builds a Docker `POST /containers/create` body preserving the inspected master's
/// configuration while switching `Image` to `new_image` and deduplicating
/// `HostConfig.Binds` by container target path so `required_binds` replace old entries
/// or are appended cleanly.
pub fn build_replace_body(
    inspected: &Value,
    new_image: &str,
    required_binds: &[(&str, &str)],
) -> Result<Value, String> {
    let config = inspected
        .get("Config")
        .and_then(Value::as_object)
        .ok_or_else(|| "container inspect missing Config object".to_owned())?;

    let mut body = serde_json::Map::new();
    body.insert("Image".to_owned(), Value::String(new_image.to_owned()));

    for key in [
        "Env",
        "Labels",
        "ExposedPorts",
        "WorkingDir",
        "Cmd",
        "Entrypoint",
    ] {
        if let Some(value) = config.get(key) {
            if !value.is_null() {
                body.insert(key.to_owned(), value.clone());
            }
        }
    }

    let mut host_config = serde_json::Map::new();
    if let Some(hc) = inspected.get("HostConfig").and_then(Value::as_object) {
        for key in [
            "PortBindings",
            "RestartPolicy",
            "NetworkMode",
            "SecurityOpt",
        ] {
            if let Some(value) = hc.get(key) {
                if !value.is_null() {
                    host_config.insert(key.to_owned(), value.clone());
                }
            }
        }
    }

    // Index required binds by normalized target path (last entry wins if repeated).
    let mut required_map: HashMap<&str, (&str, &str)> = HashMap::new();
    let mut required_order: Vec<&str> = Vec::new();
    for (volume, target) in required_binds {
        let norm = normalize_mount_path(target);
        if !required_map.contains_key(norm) {
            required_order.push(norm);
        }
        required_map.insert(norm, (volume, norm));
    }

    let mut binds: Vec<String> = Vec::new();
    let mut seen_targets: HashSet<String> = HashSet::new();

    if let Some(existing) = inspected
        .pointer("/HostConfig/Binds")
        .and_then(Value::as_array)
    {
        for entry in existing {
            let Some(bind_str) = entry.as_str() else {
                continue;
            };
            let Some(target) = bind_target_path(bind_str) else {
                binds.push(bind_str.to_owned());
                continue;
            };
            if !seen_targets.insert(target.to_owned()) {
                continue;
            }
            if let Some((volume, norm_target)) = required_map.get(target) {
                binds.push(format!("{volume}:{norm_target}"));
            } else {
                binds.push(bind_str.to_owned());
            }
        }
    }

    for norm_target in required_order {
        if seen_targets.insert(norm_target.to_owned()) {
            let (volume, target) = required_map[norm_target];
            binds.push(format!("{volume}:{target}"));
        }
    }

    host_config.insert("Binds".to_owned(), json!(binds));
    body.insert("HostConfig".to_owned(), Value::Object(host_config));

    Ok(Value::Object(body))
}

fn current_image(inspected: &Value) -> Option<String> {
    inspected
        .pointer("/Config/Image")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn container_name_from_inspect(inspected: &Value, fallback: &str) -> String {
    inspected
        .get("Name")
        .and_then(Value::as_str)
        .map(|s| s.trim_start_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

fn missing_required_mounts(inspected: &Value) -> Vec<&'static str> {
    let mounted: HashSet<&str> = inspected
        .get("Mounts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("Destination").and_then(Value::as_str))
        .map(normalize_mount_path)
        .collect();
    REQUIRED_MOUNT_TARGETS
        .iter()
        .copied()
        .filter(|target| !mounted.contains(normalize_mount_path(target)))
        .collect()
}

fn updater_socket_bind(inspected: &Value, socket: &Path) -> String {
    let sock_str = socket.to_string_lossy();
    let norm_sock = normalize_mount_path(&sock_str);
    if let Some(mounts) = inspected.get("Mounts").and_then(Value::as_array) {
        for mount in mounts {
            let Some(dest) = mount.get("Destination").and_then(Value::as_str) else {
                continue;
            };
            if normalize_mount_path(dest) == norm_sock {
                if let Some(src) = mount.get("Source").and_then(Value::as_str) {
                    if !src.is_empty() {
                        return format!("{src}:{dest}");
                    }
                }
            }
        }
    }
    format!("{sock_str}:{sock_str}")
}

fn env_volume_or_default(var: &str, default: &str) -> Result<String, String> {
    let value = match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().to_owned(),
        _ => default.to_owned(),
    };
    validate_volume_name(var, &value)?;
    Ok(value)
}

async fn spawn_updater(
    docker: &Docker,
    socket: &Path,
    inspected: &Value,
    updater_image: &str,
    spec: &ReplaceSpec,
) -> Result<(), String> {
    let spec_json = serde_json::to_string(spec).map_err(|e| format!("encode replace spec: {e}"))?;
    let socket_bind = updater_socket_bind(inspected, socket);
    let mut host_config = json!({
        "Binds": [socket_bind],
        "AutoRemove": true,
        "RestartPolicy": { "Name": "no" },
    });
    if let Some(security_opt) = inspected
        .pointer("/HostConfig/SecurityOpt")
        .filter(|v| !v.is_null())
    {
        host_config["SecurityOpt"] = security_opt.clone();
    }

    let body = json!({
        "Image": updater_image,
        "Entrypoint": [],
        "Cmd": ["nodus-aio", "--self-replace"],
        "Labels": {
            "nodus.aio.updater": "true",
        },
        "Env": [
            format!("{REPLACE_SPEC_ENV}={spec_json}"),
            format!("DOCKER_SOCKET={}", socket.display()),
            "RUST_LOG=info".to_owned(),
        ],
        "HostConfig": host_config,
    });

    docker
        .remove_container_preserve_volumes(UPDATER_CONTAINER)
        .await
        .map_err(|e| format!("remove stale updater: {e}"))?;
    docker
        .create_container(UPDATER_CONTAINER, &body)
        .await
        .map_err(|e| format!("create updater: {e}"))?;
    docker
        .start_container(UPDATER_CONTAINER)
        .await
        .map_err(|e| format!("start updater: {e}"))?;
    Ok(())
}

/// Checks if the running master container is missing any of its three required named
/// volume mounts (`/var/lib/nodus-aio`, `/var/run/app`, `/etc/caddy`). If so, creates
/// the volumes and spawns an ephemeral updater to recreate the master with them attached.
///
/// Returns `Ok(true)` when a self-replace has been triggered and the caller should wait
/// to be terminated/replaced.
pub async fn maybe_bootstrap_volumes(docker: &Docker, socket: &Path) -> Result<bool, String> {
    if let Ok(raw) = std::env::var("NODUS_AIO_AUTO_BOOTSTRAP") {
        let lower = raw.trim().to_ascii_lowercase();
        if lower == "0" || lower == "false" {
            return Ok(false);
        }
    }

    let Some(self_id) = detect_self_id() else {
        return Ok(false);
    };
    let Some(inspected) = docker
        .inspect_container_raw(&self_id)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };

    let missing = missing_required_mounts(&inspected);
    if missing.is_empty() {
        return Ok(false);
    }

    let state_volume = env_volume_or_default("NODUS_AIO_STATE_VOLUME", DEFAULT_STATE_VOLUME)?;
    let sockets_volume = env_volume_or_default("NODUS_AIO_SOCKETS_VOLUME", DEFAULT_SOCKETS_VOLUME)?;
    let caddy_volume = env_volume_or_default("NODUS_AIO_CADDY_VOLUME", DEFAULT_CADDY_VOLUME)?;

    let volumes_to_ensure = vec![
        state_volume.clone(),
        sockets_volume.clone(),
        caddy_volume.clone(),
    ];
    for volume in &volumes_to_ensure {
        docker
            .ensure_volume(volume)
            .await
            .map_err(|e| format!("ensure volume {volume}: {e}"))?;
    }

    let image = current_image(&inspected)
        .ok_or_else(|| "master container inspect missing Config.Image".to_owned())?;
    let target_id = inspected
        .get("Id")
        .and_then(Value::as_str)
        .unwrap_or(&self_id)
        .to_owned();
    let target_name = container_name_from_inspect(&inspected, &self_id);
    let required_binds = [
        (state_volume.as_str(), STATE_DIR),
        (sockets_volume.as_str(), SOCKET_DIR),
        (caddy_volume.as_str(), CADDY_CONFIG_DIR),
    ];
    let create_body = build_replace_body(&inspected, &image, &required_binds)?;

    tracing::info!(
        "master container {target_name} is missing mounts {missing:?}; bootstrapping volumes and replacing self"
    );

    let spec = ReplaceSpec {
        target_name,
        target_id,
        image: image.clone(),
        pull_before_replace: false,
        volumes_to_ensure,
        create_body,
    };
    spawn_updater(docker, socket, &inspected, &image, &spec).await?;
    Ok(true)
}

/// Spawns `nodus-aio-updater` to restart (or pull and update) the master container with
/// the configured volumes and image. Returns immediately so the HTTP API can reply `202`.
pub async fn trigger_self_replace(
    docker: &Docker,
    socket: &Path,
    config: &Config,
    pull_new_image: bool,
) -> Result<String, String> {
    if !config.allow_master_self_update {
        return Err("master self-update is disabled in configuration".to_owned());
    }
    config.validate()?;

    let volumes_to_ensure = if config.auto_create_volumes {
        vec![
            config.state_volume.clone(),
            config.sockets_volume.clone(),
            config.caddy_volume.clone(),
        ]
    } else {
        Vec::new()
    };
    for volume in &volumes_to_ensure {
        docker
            .ensure_volume(volume)
            .await
            .map_err(|e| format!("ensure volume {volume}: {e}"))?;
    }

    let self_id = detect_self_id()
        .ok_or_else(|| "cannot determine master container id or name".to_owned())?;
    let inspected = docker
        .inspect_container_raw(&self_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("master container {self_id} not found"))?;

    let running_image = current_image(&inspected)
        .ok_or_else(|| "master container inspect missing Config.Image".to_owned())?;
    let target_image = if pull_new_image {
        config.master_image_ref()
    } else {
        running_image.clone()
    };
    let target_id = inspected
        .get("Id")
        .and_then(Value::as_str)
        .unwrap_or(&self_id)
        .to_owned();
    let target_name = container_name_from_inspect(&inspected, &self_id);
    let required_binds = [
        (config.state_volume.as_str(), STATE_DIR),
        (config.sockets_volume.as_str(), SOCKET_DIR),
        (config.caddy_volume.as_str(), CADDY_CONFIG_DIR),
    ];
    let create_body = build_replace_body(&inspected, &target_image, &required_binds)?;

    let spec = ReplaceSpec {
        target_name,
        target_id,
        image: target_image.clone(),
        pull_before_replace: pull_new_image,
        volumes_to_ensure,
        create_body,
    };
    spawn_updater(docker, socket, &inspected, &running_image, &spec).await?;
    Ok(target_image)
}

/// Runs inside the ephemeral `nodus-aio-updater` container (`--self-replace`).
pub async fn run_self_replace(docker: &Docker) -> Result<(), String> {
    let raw = std::env::var(REPLACE_SPEC_ENV)
        .map_err(|_| format!("missing {REPLACE_SPEC_ENV} environment variable"))?;
    let spec: ReplaceSpec =
        serde_json::from_str(&raw).map_err(|e| format!("parse {REPLACE_SPEC_ENV}: {e}"))?;

    // Give the old master time to flush its HTTP 202 response.
    tokio::time::sleep(Duration::from_millis(500)).await;

    if spec.pull_before_replace {
        tracing::info!("pulling master image {}", spec.image);
        docker
            .pull_image(&spec.image)
            .await
            .map_err(|e| format!("pull {}: {e}", spec.image))?;
    }

    for volume in &spec.volumes_to_ensure {
        docker
            .ensure_volume(volume)
            .await
            .map_err(|e| format!("ensure volume {volume}: {e}"))?;
    }

    tracing::info!(
        "stopping and removing old master container {} ({})",
        spec.target_name,
        spec.target_id
    );
    docker
        .stop_container(&spec.target_id)
        .await
        .map_err(|e| format!("stop {}: {e}", spec.target_id))?;
    docker
        .remove_container_preserve_volumes(&spec.target_id)
        .await
        .map_err(|e| format!("remove {}: {e}", spec.target_id))?;
    if !spec.target_name.is_empty() && spec.target_name != spec.target_id {
        docker
            .remove_container_preserve_volumes(&spec.target_name)
            .await
            .map_err(|e| format!("remove {}: {e}", spec.target_name))?;
    }

    tracing::info!(
        "creating replacement master container {} from {}",
        spec.target_name,
        spec.image
    );
    docker
        .create_container(&spec.target_name, &spec.create_body)
        .await
        .map_err(|e| format!("create {}: {e}", spec.target_name))?;
    docker
        .start_container(&spec.target_name)
        .await
        .map_err(|e| format!("start {}: {e}", spec.target_name))?;
    tracing::info!("master container {} started", spec.target_name);
    Ok(())
}

/// Returns the `master` status block included in `GET /api/status`.
pub async fn master_status(docker: &Docker, config: &Config) -> Value {
    let self_id = detect_self_id();
    let inspected = match self_id.as_deref() {
        Some(id) => docker.inspect_container_raw(id).await.ok().flatten(),
        None => None,
    };
    let self_manage_available = inspected.is_some();
    let container_name = inspected
        .as_ref()
        .map(|v| container_name_from_inspect(v, self_id.as_deref().unwrap_or("")))
        .or(self_id);
    let image = inspected.as_ref().and_then(current_image);
    json!({
        "container_name": container_name,
        "image": image,
        "self_manage_available": self_manage_available,
        "allow_master_self_update": config.allow_master_self_update,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inspect(binds: Value) -> Value {
        json!({
            "Id": "abc123def456",
            "Name": "/nodus-aio-master",
            "Config": {
                "Image": "ghcr.io/nodus-social/nodus-aio:v0.1.0",
                "Env": ["NODUS_AIO_BIND=0.0.0.0:8080"],
                "Labels": {"org.example": "yes"},
                "ExposedPorts": {"8080/tcp": {}},
                "WorkingDir": "/app",
                "Cmd": ["nodus-aio"],
                "Entrypoint": ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint"],
            },
            "HostConfig": {
                "Binds": binds,
                "PortBindings": {
                    "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]
                },
                "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                "NetworkMode": "bridge",
                "SecurityOpt": ["label=disable"],
            },
            "Mounts": [
                {"Destination": "/var/run/docker.sock", "Source": "/run/user/1000/podman/podman.sock"},
                {"Destination": "/var/lib/nodus-aio", "Source": "/var/lib/docker/volumes/old-state/_data"},
            ]
        })
    }

    #[test]
    fn build_replace_body_preserves_socket_ports_and_adds_missing_volumes() {
        let inspected = sample_inspect(json!([
            "/var/run/docker.sock:/var/run/docker.sock:ro",
            "/srv/extra:/extra:rw"
        ]));
        let body = build_replace_body(
            &inspected,
            "ghcr.io/nodus-social/nodus-aio:v0.2.0",
            &[
                ("nodus-aio-state", STATE_DIR),
                ("nodus-aio-sockets", SOCKET_DIR),
                ("nodus-aio-caddy", CADDY_CONFIG_DIR),
            ],
        )
        .unwrap();

        assert_eq!(body["Image"], "ghcr.io/nodus-social/nodus-aio:v0.2.0");
        assert_eq!(body["Env"], json!(["NODUS_AIO_BIND=0.0.0.0:8080"]));
        assert_eq!(body["Labels"], json!({"org.example": "yes"}));
        assert_eq!(body["ExposedPorts"], json!({"8080/tcp": {}}));
        assert_eq!(body["WorkingDir"], "/app");
        assert_eq!(body["Cmd"], json!(["nodus-aio"]));
        assert_eq!(
            body["Entrypoint"],
            json!(["/usr/bin/tini", "--", "/usr/local/bin/entrypoint"])
        );
        assert_eq!(
            body["HostConfig"]["PortBindings"]["8080/tcp"][0]["HostPort"],
            "8080"
        );
        assert_eq!(
            body["HostConfig"]["RestartPolicy"]["Name"],
            "unless-stopped"
        );
        assert_eq!(body["HostConfig"]["NetworkMode"], "bridge");
        assert_eq!(body["HostConfig"]["SecurityOpt"], json!(["label=disable"]));
        assert_eq!(
            body["HostConfig"]["Binds"],
            json!([
                "/var/run/docker.sock:/var/run/docker.sock:ro",
                "/srv/extra:/extra:rw",
                "nodus-aio-state:/var/lib/nodus-aio",
                "nodus-aio-sockets:/var/run/app",
                "nodus-aio-caddy:/etc/caddy"
            ])
        );
    }

    #[test]
    fn build_replace_body_updates_changed_volume_without_duplicating_target() {
        let inspected = sample_inspect(json!([
            "/var/run/docker.sock:/var/run/docker.sock",
            "old-state:/var/lib/nodus-aio",
            "dup-state:/var/lib/nodus-aio:ro",
            "nodus-aio-sockets:/var/run/app/",
            "old-caddy:/etc/caddy:ro"
        ]));
        let body = build_replace_body(
            &inspected,
            "ghcr.io/nodus-social/nodus-aio:latest",
            &[
                ("new-state", STATE_DIR),
                ("nodus-aio-sockets", SOCKET_DIR),
                ("new-caddy", CADDY_CONFIG_DIR),
            ],
        )
        .unwrap();

        assert_eq!(
            body["HostConfig"]["Binds"],
            json!([
                "/var/run/docker.sock:/var/run/docker.sock",
                "new-state:/var/lib/nodus-aio",
                "nodus-aio-sockets:/var/run/app",
                "new-caddy:/etc/caddy"
            ])
        );
    }

    #[test]
    fn missing_mounts_and_updater_socket_bind_inspect_mounts() {
        let inspected = sample_inspect(json!([]));
        assert_eq!(
            missing_required_mounts(&inspected),
            vec![SOCKET_DIR, CADDY_CONFIG_DIR]
        );
        assert_eq!(
            updater_socket_bind(&inspected, Path::new("/var/run/docker.sock")),
            "/run/user/1000/podman/podman.sock:/var/run/docker.sock"
        );
    }

    #[test]
    fn replace_spec_round_trips_through_serde_json() {
        let spec = ReplaceSpec {
            target_name: "nodus-aio-master".to_owned(),
            target_id: "abc123def456".to_owned(),
            image: "ghcr.io/nodus-social/nodus-aio:latest".to_owned(),
            pull_before_replace: true,
            volumes_to_ensure: vec!["nodus-aio-state".to_owned()],
            create_body: json!({"Image": "ghcr.io/nodus-social/nodus-aio:latest"}),
        };
        let encoded = serde_json::to_string(&spec).unwrap();
        let decoded: ReplaceSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, spec);
    }
}
