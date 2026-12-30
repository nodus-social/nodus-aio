//! Minimal Docker Engine API client over the Unix socket.
//!
//! The master container is the only component with `/var/run/docker.sock`; this module
//! wraps the handful of endpoints needed to manage the Nodus sibling containers using
//! plain HTTP over the socket via `reqwest`'s Unix-socket connector. The API version is
//! pinned to v1.41, which Docker Engine and Podman's compatibility API both serve.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const API: &str = "http://localhost/v1.41";

#[derive(Debug, Clone, Serialize)]
pub struct DockerError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for DockerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            write!(f, "docker: {}", self.message)
        } else {
            write!(f, "docker ({}): {}", self.status, self.message)
        }
    }
}

impl std::error::Error for DockerError {}

fn err(status: u16, message: impl Into<String>) -> DockerError {
    DockerError {
        status,
        message: message.into(),
    }
}

/// One container as listed/inspected from the view of the AIO interface.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerInfo {
    pub name: String,
    pub role: String,
    pub revision: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub health: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Docker {
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct DockerMessage {
    message: Option<String>,
}

impl Docker {
    pub fn connect(socket: &Path) -> Result<Self, DockerError> {
        let client = reqwest::Client::builder()
            .unix_socket(socket.to_path_buf())
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| err(0, format!("build docker client: {e}")))?;
        Ok(Self { client })
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<(u16, String), DockerError> {
        let url = format!("{API}{path}");
        let mut req = self.client.request(method, &url);
        if let Some(body) = body {
            req = req.json(&body);
        }
        if let Some(timeout) = timeout {
            req = req.timeout(timeout);
        }
        let response = req
            .send()
            .await
            .map_err(|e| err(0, format!("{path}: {e}")))?;
        let status = response.status().as_u16();
        let text = response
            .text()
            .await
            .map_err(|e| err(status, format!("read {path}: {e}")))?;
        Ok((status, text))
    }

    fn error_from(status: u16, text: &str, path: &str) -> DockerError {
        let message = serde_json::from_str::<DockerMessage>(text)
            .ok()
            .and_then(|m| m.message)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| {
                if text.trim().is_empty() {
                    format!("{path} returned {status}")
                } else {
                    text.trim().to_owned()
                }
            });
        err(status, message)
    }

    pub async fn ping(&self) -> Result<(), DockerError> {
        let (status, text) = self
            .request(reqwest::Method::GET, "/_ping", None, None)
            .await?;
        if status == 200 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, "/_ping"))
        }
    }

    pub async fn ensure_network(&self, name: &str) -> Result<(), DockerError> {
        let (status, text) = self
            .request(
                reqwest::Method::POST,
                "/networks/create",
                Some(json!({"Name": name, "CheckDuplicate": true})),
                None,
            )
            .await?;
        if status == 200 || status == 201 || status == 409 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, "/networks/create"))
        }
    }

    pub async fn ensure_volume(&self, name: &str) -> Result<(), DockerError> {
        let (status, text) = self
            .request(
                reqwest::Method::POST,
                "/volumes/create",
                Some(json!({"Name": name})),
                None,
            )
            .await?;
        if status == 200 || status == 201 || status == 409 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, "/volumes/create"))
        }
    }

    pub async fn image_exists(&self, image: &str) -> Result<bool, DockerError> {
        let (status, text) = self
            .request(
                reqwest::Method::GET,
                &format!("/images/{image}/json"),
                None,
                None,
            )
            .await?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(Self::error_from(status, &text, "image inspect")),
        }
    }

    /// Pulls `image` (`repo[:tag]`), reporting an error if the stream reports one.
    pub async fn pull_image(&self, image: &str) -> Result<(), DockerError> {
        let (repo, tag) = split_image(image);
        let path = format!(
            "/images/create?fromImage={}&tag={}",
            path_encode(repo),
            path_encode(tag)
        );
        let (status, text) = self
            .request(
                reqwest::Method::POST,
                &path,
                None,
                Some(Duration::from_secs(900)),
            )
            .await?;
        if status != 200 {
            return Err(Self::error_from(status, &text, &path));
        }
        for line in text.lines() {
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(message) = value
                .pointer("/errorDetail/message")
                .and_then(Value::as_str)
                .or_else(|| value.get("error").and_then(Value::as_str))
            {
                return Err(err(500, message.to_owned()));
            }
        }
        Ok(())
    }

    pub async fn ensure_image(&self, image: &str) -> Result<(), DockerError> {
        if !self.image_exists(image).await? {
            self.pull_image(image).await?;
        }
        Ok(())
    }

    pub async fn remove_container(&self, name: &str) -> Result<(), DockerError> {
        self.remove_container_inner(name, true).await
    }

    pub async fn remove_container_preserve_volumes(&self, name: &str) -> Result<(), DockerError> {
        self.remove_container_inner(name, false).await
    }

    async fn remove_container_inner(
        &self,
        name: &str,
        remove_volumes: bool,
    ) -> Result<(), DockerError> {
        let v = if remove_volumes { "true" } else { "false" };
        let path = format!("/containers/{}?force=true&v={v}", path_encode(name));
        let (status, text) = self
            .request(reqwest::Method::DELETE, &path, None, None)
            .await?;
        if status == 200 || status == 204 || status == 404 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, &path))
        }
    }

    pub async fn create_container(&self, name: &str, body: &Value) -> Result<String, DockerError> {
        let path = format!("/containers/create?name={}", path_encode(name));
        let (status, text) = self
            .request(reqwest::Method::POST, &path, Some(body.clone()), None)
            .await?;
        if status != 201 {
            return Err(Self::error_from(status, &text, &path));
        }
        #[derive(Deserialize)]
        struct Created {
            #[serde(rename = "Id")]
            id: String,
        }
        serde_json::from_str::<Created>(&text)
            .map(|c| c.id)
            .map_err(|e| err(status, format!("decode create response: {e}")))
    }

    pub async fn start_container(&self, name: &str) -> Result<(), DockerError> {
        let path = format!("/containers/{name}/start");
        let (status, text) = self
            .request(reqwest::Method::POST, &path, None, None)
            .await?;
        if status == 200 || status == 204 || status == 304 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, &path))
        }
    }

    pub async fn stop_container(&self, name: &str) -> Result<(), DockerError> {
        let path = format!("/containers/{name}/stop?t=10");
        let (status, text) = self
            .request(reqwest::Method::POST, &path, None, None)
            .await?;
        if status == 200 || status == 204 || status == 304 || status == 404 {
            Ok(())
        } else {
            Err(Self::error_from(status, &text, &path))
        }
    }

    pub async fn inspect_container_raw(
        &self,
        id_or_name: &str,
    ) -> Result<Option<Value>, DockerError> {
        let path = format!("/containers/{}/json", path_encode(id_or_name));
        let (status, text) = self
            .request(reqwest::Method::GET, &path, None, None)
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(Self::error_from(status, &text, &path));
        }
        let value: Value =
            serde_json::from_str(&text).map_err(|e| err(status, format!("decode inspect: {e}")))?;
        Ok(Some(value))
    }

    pub async fn inspect_container(
        &self,
        name: &str,
    ) -> Result<Option<ContainerInfo>, DockerError> {
        let Some(value) = self.inspect_container_raw(name).await? else {
            return Ok(None);
        };
        let role = value
            .pointer("/Config/Labels/nodus.aio.role")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let revision = value
            .pointer("/Config/Labels/nodus.aio.revision")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let image = value
            .pointer("/Config/Image")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let state = value
            .pointer("/State/Status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let health = value
            .pointer("/State/Health/Status")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let status_text = value
            .pointer("/State/Status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        Ok(Some(ContainerInfo {
            name: value
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .trim_start_matches('/')
                .to_owned(),
            role,
            revision,
            image,
            state,
            status: status_text,
            health,
        }))
    }

    /// Lists containers carrying the master's managed label.
    pub async fn list_managed(&self) -> Result<Vec<ContainerInfo>, DockerError> {
        let filters = serde_json::to_string(&json!({"label": ["nodus.aio.managed=true"]}))
            .unwrap_or_else(|_| "{}".to_owned());
        let path = format!(
            "/containers/json?all=true&filters={}",
            path_encode(&filters)
        );
        let (status, text) = self
            .request(reqwest::Method::GET, &path, None, None)
            .await?;
        if status != 200 {
            return Err(Self::error_from(status, &text, &path));
        }
        #[derive(Deserialize)]
        struct Summary {
            #[serde(rename = "Names")]
            names: Vec<String>,
            #[serde(rename = "Image")]
            image: String,
            #[serde(rename = "State")]
            state: String,
            #[serde(rename = "Status")]
            status: String,
            #[serde(rename = "Labels")]
            labels: Option<std::collections::HashMap<String, String>>,
        }
        let summaries: Vec<Summary> = serde_json::from_str(&text)
            .map_err(|e| err(status, format!("decode container list: {e}")))?;
        let mut out = Vec::new();
        for s in summaries {
            let name = s
                .names
                .first()
                .cloned()
                .unwrap_or_default()
                .trim_start_matches('/')
                .to_owned();
            let role = s
                .labels
                .as_ref()
                .and_then(|l| l.get("nodus.aio.role"))
                .cloned()
                .unwrap_or_default();
            let revision = s
                .labels
                .as_ref()
                .and_then(|l| l.get("nodus.aio.revision"))
                .cloned()
                .unwrap_or_default();
            let health = self
                .inspect_container(&name)
                .await
                .ok()
                .flatten()
                .and_then(|c| c.health);
            out.push(ContainerInfo {
                name,
                role,
                revision,
                image: s.image,
                state: s.state,
                status: s.status,
                health,
            });
        }
        Ok(out)
    }

    /// Returns the last `tail` lines of a container's stdout+stderr.
    pub async fn logs(&self, name: &str, tail: u32) -> Result<String, DockerError> {
        let path =
            format!("/containers/{name}/logs?stdout=true&stderr=true&timestamps=false&tail={tail}");
        let response = self
            .client
            .get(format!("{API}{path}"))
            .send()
            .await
            .map_err(|e| err(0, format!("{path}: {e}")))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| err(status, format!("read {path}: {e}")))?;
        if status != 200 {
            let text = String::from_utf8_lossy(&bytes);
            return Err(Self::error_from(status, &text, &path));
        }
        Ok(parse_log_frames(&bytes))
    }
}

/// Splits `repo[:tag]` at the last colon after the last slash.
fn split_image(image: &str) -> (&str, &str) {
    match image.rfind(':') {
        Some(idx) if !image[idx + 1..].contains('/') => (&image[..idx], &image[idx + 1..]),
        _ => (image, "latest"),
    }
}

/// Percent-encodes a query value.
fn path_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Decodes Docker's multiplexed log frames (8-byte header: stream, 0, 0, 0, len BE32).
pub fn parse_log_frames(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    let mut parsed_any = false;
    while i + 8 <= bytes.len() {
        let frame_len =
            u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        let start = i + 8;
        let Some(end) = start.checked_add(frame_len) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        out.push_str(&String::from_utf8_lossy(&bytes[start..end]));
        parsed_any = true;
        i = end;
    }
    if !parsed_any {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    if i < bytes.len() {
        out.push_str(&String::from_utf8_lossy(&bytes[i..]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_image_and_tag() {
        assert_eq!(
            split_image("postgres:15-bookworm"),
            ("postgres", "15-bookworm")
        );
        assert_eq!(
            split_image("ghcr.io/nodus-social/nodus-web:latest"),
            ("ghcr.io/nodus-social/nodus-web", "latest")
        );
        assert_eq!(
            split_image("ghcr.io/nodus-social/nodus-web"),
            ("ghcr.io/nodus-social/nodus-web", "latest")
        );
    }

    #[test]
    fn parses_multiplexed_log_frames() {
        let mut stream = Vec::new();
        for (kind, text) in [(1u8, "one\n"), (2u8, "two\n")] {
            stream.push(kind);
            stream.extend_from_slice(&[0, 0, 0]);
            stream.extend_from_slice(&(text.len() as u32).to_be_bytes());
            stream.extend_from_slice(text.as_bytes());
        }
        assert_eq!(parse_log_frames(&stream), "one\ntwo\n");
        assert_eq!(parse_log_frames(b"plain text"), "plain text");
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(path_encode("a/b:c"), "a%2Fb%3Ac");
        assert_eq!(path_encode("hello world"), "hello%20world");
    }
}
