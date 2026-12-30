//! Persistent master-container configuration and generated secrets.
//!
//! State lives under `/var/lib/nodus-aio` (the `nodus-aio-state` volume):
//!   config.json      instance inventory and bootstrap settings (mode 0600)
//!   passphrase       the AIO interface passphrase, printed once on first boot
//!   db-password      generated Postgres password for the `nodus` role
//!   token-enc-key    generated key sealing sync tokens in `feed`/`calc`
//!
//! Every file is read and written as root inside the master container; the master is the
//! only container that mounts this volume.

use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const STATE_DIR: &str = "/var/lib/nodus-aio";
pub const CADDY_CONFIG_DIR: &str = "/etc/caddy";
pub const SOCKET_DIR: &str = "/var/run/app";

pub const DEFAULT_MASTER_IMAGE: &str = "ghcr.io/nodus-social/nodus-aio";
pub const DEFAULT_MASTER_IMAGE_TAG: &str = "latest";
pub const DEFAULT_STATE_VOLUME: &str = "nodus-aio-state";
pub const DEFAULT_SOCKETS_VOLUME: &str = "nodus-aio-sockets";
pub const DEFAULT_CADDY_VOLUME: &str = "nodus-aio-caddy";
pub const DEFAULT_DATA_VOLUME: &str = "nodus-aio-data";
pub const DEFAULT_POSTGRES_VOLUME: &str = "nodus-aio-postgres";
pub const DEFAULT_CADDY_DATA_VOLUME: &str = "nodus-aio-caddy-data";

/// How the public ingress terminates TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Plain HTTP on `:8080` inside Caddy, published on `http_port`.
    #[default]
    Http,
    /// Plain HTTP on `:8080`, intended for an external reverse proxy terminating TLS.
    Proxy,
    /// Caddy owns the domain and obtains certificates automatically (ports 80/443).
    Auto,
}

/// Settings the wizard edits. Secrets inside this struct (the bootstrap password) are
/// stored in config.json mode 0600 and redacted from API responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub domain: String,
    pub base_url: String,
    pub title: String,
    pub description: String,
    pub contact_email: String,
    pub auth_secure_cookies: bool,
    pub bootstrap_email: String,
    pub bootstrap_username: String,
    pub bootstrap_password: String,
    pub tls_mode: TlsMode,
    /// Host port for plain HTTP (or the HTTP challenge/redirect port in auto mode).
    pub http_port: u16,
    /// Host port for HTTPS when `tls_mode` is `auto`.
    pub https_port: u16,
    /// Tag pulled from the backend/web repositories (e.g. `latest` or `v0.1.0`).
    pub image_tag: String,
    pub backend_image: String,
    pub web_image: String,
    pub postgres_image: String,
    pub master_image: String,
    pub master_image_tag: String,
    pub auto_create_volumes: bool,
    pub allow_master_self_update: bool,
    pub state_volume: String,
    pub sockets_volume: String,
    pub caddy_volume: String,
    pub data_volume: String,
    pub postgres_volume: String,
    pub caddy_data_volume: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domain: "localhost".to_owned(),
            base_url: "http://localhost".to_owned(),
            title: "Nodus".to_owned(),
            description: String::new(),
            contact_email: String::new(),
            auth_secure_cookies: false,
            bootstrap_email: String::new(),
            bootstrap_username: String::new(),
            bootstrap_password: String::new(),
            tls_mode: TlsMode::Http,
            http_port: 80,
            https_port: 443,
            image_tag: "latest".to_owned(),
            backend_image: "ghcr.io/nodus-social/nodus-backend".to_owned(),
            web_image: "ghcr.io/nodus-social/nodus-web".to_owned(),
            postgres_image: "postgres:15-bookworm".to_owned(),
            master_image: DEFAULT_MASTER_IMAGE.to_owned(),
            master_image_tag: DEFAULT_MASTER_IMAGE_TAG.to_owned(),
            auto_create_volumes: true,
            allow_master_self_update: true,
            state_volume: DEFAULT_STATE_VOLUME.to_owned(),
            sockets_volume: DEFAULT_SOCKETS_VOLUME.to_owned(),
            caddy_volume: DEFAULT_CADDY_VOLUME.to_owned(),
            data_volume: DEFAULT_DATA_VOLUME.to_owned(),
            postgres_volume: DEFAULT_POSTGRES_VOLUME.to_owned(),
            caddy_data_volume: DEFAULT_CADDY_DATA_VOLUME.to_owned(),
        }
    }
}

/// Validates a Docker/Podman named volume identifier.
pub fn validate_volume_name(field: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("{field} must be between 1 and 128 characters"));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(format!("{field} must not be empty"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!("{field} must start with an ASCII letter or digit"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
        return Err(format!(
            "{field} may only contain ASCII letters, digits, '_', '.', or '-'"
        ));
    }
    Ok(())
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.domain.trim().is_empty() {
            return Err("domain must not be empty".into());
        }
        if !self
            .domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            || self.domain.starts_with('.')
            || self.domain.ends_with('.')
            || self.domain.contains("..")
        {
            return Err("domain must be a hostname (letters, digits, hyphen, dot)".into());
        }
        if self.base_url.trim().is_empty() {
            return Err("base_url must not be empty".into());
        }
        if !(self.base_url.starts_with("http://") || self.base_url.starts_with("https://")) {
            return Err("base_url must start with http:// or https://".into());
        }
        if self
            .base_url
            .chars()
            .any(|c| c.is_whitespace() || c == '\n' || c == '\r')
        {
            return Err("base_url must not contain whitespace".into());
        }
        if !self.contact_email.is_empty()
            && self.contact_email.chars().any(|c| {
                c.is_whitespace()
                    || c == '{'
                    || c == '}'
                    || c == '"'
                    || c == '`'
                    || c == '\\'
                    || c == '\n'
                    || c == '\r'
            })
        {
            return Err(
                "contact_email must not contain whitespace, quotes, backticks or braces".into(),
            );
        }
        let bootstrap = [
            &self.bootstrap_email,
            &self.bootstrap_username,
            &self.bootstrap_password,
        ];
        let bootstrap_set = bootstrap.iter().filter(|v| !v.trim().is_empty()).count();
        if bootstrap_set != 0 && bootstrap_set != 3 {
            return Err(
                "bootstrap email, username and password must be set together or all left empty"
                    .into(),
            );
        }
        if self.image_tag.trim().is_empty() {
            return Err("image_tag must not be empty".into());
        }
        for (name, repo) in [
            ("backend_image", &self.backend_image),
            ("web_image", &self.web_image),
            ("postgres_image", &self.postgres_image),
            ("master_image", &self.master_image),
            ("master_image_tag", &self.master_image_tag),
        ] {
            if repo.trim().is_empty() || repo.contains(char::is_whitespace) {
                return Err(format!("{name} must be a non-empty image reference"));
            }
        }
        for (name, volume) in [
            ("state_volume", &self.state_volume),
            ("sockets_volume", &self.sockets_volume),
            ("caddy_volume", &self.caddy_volume),
            ("data_volume", &self.data_volume),
            ("postgres_volume", &self.postgres_volume),
            ("caddy_data_volume", &self.caddy_data_volume),
        ] {
            validate_volume_name(name, volume)?;
        }
        if self.http_port == 0 || self.https_port == 0 {
            return Err("ports must be between 1 and 65535".into());
        }
        if self.tls_mode == TlsMode::Auto && self.http_port == self.https_port {
            return Err("http_port and https_port must differ in auto TLS mode".into());
        }
        if self.tls_mode == TlsMode::Auto && self.domain == "localhost" {
            return Err("auto TLS needs a publicly resolvable domain".into());
        }
        Ok(())
    }

    /// Role-specific backend image reference: `<backend_image>-<role>:<image_tag>`.
    pub fn backend_image_ref(&self, role: &str) -> String {
        format!("{}-{role}:{}", self.backend_image, self.image_tag)
    }

    pub fn web_image_ref(&self) -> String {
        format!("{}:{}", self.web_image, self.image_tag)
    }

    pub fn master_image_ref(&self) -> String {
        format!("{}:{}", self.master_image, self.master_image_tag)
    }

    /// Copy of the config with secrets removed, for API responses.
    pub fn redacted(&self) -> ConfigView {
        ConfigView {
            domain: self.domain.clone(),
            base_url: self.base_url.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            contact_email: self.contact_email.clone(),
            auth_secure_cookies: self.auth_secure_cookies,
            bootstrap_email: self.bootstrap_email.clone(),
            bootstrap_username: self.bootstrap_username.clone(),
            bootstrap_password_set: !self.bootstrap_password.is_empty(),
            tls_mode: self.tls_mode,
            http_port: self.http_port,
            https_port: self.https_port,
            image_tag: self.image_tag.clone(),
            backend_image: self.backend_image.clone(),
            web_image: self.web_image.clone(),
            postgres_image: self.postgres_image.clone(),
            master_image: self.master_image.clone(),
            master_image_tag: self.master_image_tag.clone(),
            auto_create_volumes: self.auto_create_volumes,
            allow_master_self_update: self.allow_master_self_update,
            state_volume: self.state_volume.clone(),
            sockets_volume: self.sockets_volume.clone(),
            caddy_volume: self.caddy_volume.clone(),
            data_volume: self.data_volume.clone(),
            postgres_volume: self.postgres_volume.clone(),
            caddy_data_volume: self.caddy_data_volume.clone(),
        }
    }
}

/// Config as returned by `GET /api/status`; the bootstrap password is write-only.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigView {
    pub domain: String,
    pub base_url: String,
    pub title: String,
    pub description: String,
    pub contact_email: String,
    pub auth_secure_cookies: bool,
    pub bootstrap_email: String,
    pub bootstrap_username: String,
    pub bootstrap_password_set: bool,
    pub tls_mode: TlsMode,
    pub http_port: u16,
    pub https_port: u16,
    pub image_tag: String,
    pub backend_image: String,
    pub web_image: String,
    pub postgres_image: String,
    pub master_image: String,
    pub master_image_tag: String,
    pub auto_create_volumes: bool,
    pub allow_master_self_update: bool,
    pub state_volume: String,
    pub sockets_volume: String,
    pub caddy_volume: String,
    pub data_volume: String,
    pub postgres_volume: String,
    pub caddy_data_volume: String,
}

/// Editable config payload from the wizard/API.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ConfigUpdate {
    pub domain: String,
    pub base_url: String,
    pub title: String,
    pub description: String,
    pub contact_email: String,
    pub auth_secure_cookies: bool,
    pub bootstrap_email: String,
    pub bootstrap_username: String,
    /// Empty means "keep the stored password".
    pub bootstrap_password: String,
    pub tls_mode: TlsMode,
    pub http_port: u16,
    pub https_port: u16,
    pub image_tag: String,
    pub backend_image: String,
    pub web_image: String,
    pub postgres_image: String,
    pub master_image: String,
    pub master_image_tag: String,
    pub auto_create_volumes: bool,
    pub allow_master_self_update: bool,
    pub state_volume: String,
    pub sockets_volume: String,
    pub caddy_volume: String,
    pub data_volume: String,
    pub postgres_volume: String,
    pub caddy_data_volume: String,
}

impl Default for ConfigUpdate {
    fn default() -> Self {
        let c = Config::default();
        Self {
            domain: c.domain,
            base_url: c.base_url,
            title: c.title,
            description: c.description,
            contact_email: c.contact_email,
            auth_secure_cookies: c.auth_secure_cookies,
            bootstrap_email: c.bootstrap_email,
            bootstrap_username: c.bootstrap_username,
            bootstrap_password: String::new(),
            tls_mode: c.tls_mode,
            http_port: c.http_port,
            https_port: c.https_port,
            image_tag: c.image_tag,
            backend_image: c.backend_image,
            web_image: c.web_image,
            postgres_image: c.postgres_image,
            master_image: c.master_image,
            master_image_tag: c.master_image_tag,
            auto_create_volumes: c.auto_create_volumes,
            allow_master_self_update: c.allow_master_self_update,
            state_volume: c.state_volume,
            sockets_volume: c.sockets_volume,
            caddy_volume: c.caddy_volume,
            data_volume: c.data_volume,
            postgres_volume: c.postgres_volume,
            caddy_data_volume: c.caddy_data_volume,
        }
    }
}

impl ConfigUpdate {
    pub fn apply(self, previous: &Config) -> Config {
        let clear_bootstrap =
            self.bootstrap_email.trim().is_empty() && self.bootstrap_username.trim().is_empty();
        let bootstrap_password = if clear_bootstrap {
            String::new()
        } else if self.bootstrap_password.is_empty() {
            previous.bootstrap_password.clone()
        } else {
            self.bootstrap_password.clone()
        };
        Config {
            domain: self.domain,
            base_url: self.base_url,
            title: self.title,
            description: self.description,
            contact_email: self.contact_email,
            auth_secure_cookies: self.auth_secure_cookies,
            bootstrap_email: self.bootstrap_email,
            bootstrap_username: self.bootstrap_username,
            bootstrap_password,
            tls_mode: self.tls_mode,
            http_port: self.http_port,
            https_port: self.https_port,
            image_tag: self.image_tag,
            backend_image: self.backend_image,
            web_image: self.web_image,
            postgres_image: self.postgres_image,
            master_image: self.master_image,
            master_image_tag: self.master_image_tag,
            auto_create_volumes: self.auto_create_volumes,
            allow_master_self_update: self.allow_master_self_update,
            state_volume: self.state_volume,
            sockets_volume: self.sockets_volume,
            caddy_volume: self.caddy_volume,
            data_volume: self.data_volume,
            postgres_volume: self.postgres_volume,
            caddy_data_volume: self.caddy_data_volume,
        }
    }
}

/// Everything the master needs on disk, loaded at boot and kept in memory.
#[derive(Debug, Clone)]
pub struct StateFiles {
    pub dir: PathBuf,
    pub config: Config,
    pub passphrase: String,
    pub db_password: String,
    pub token_enc_key: String,
    pub passphrase_created: bool,
}

#[derive(Debug, Serialize)]
pub struct StateError(pub String);

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StateError {}

fn state_err(context: &str, error: impl std::fmt::Display) -> StateError {
    StateError(format!("{context}: {error}"))
}

fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Reads or generates one secret file in the state directory.
fn ensure_secret(
    path: &Path,
    generate: impl FnOnce() -> String,
) -> Result<(String, bool), StateError> {
    if path.exists() {
        let value = fs::read_to_string(path).map_err(|e| state_err("read secret", e))?;
        let value = value.trim().to_owned();
        if !value.is_empty() {
            return Ok((value, false));
        }
    }
    let value = generate();
    write_private(path, value.as_bytes()).map_err(|e| state_err("write secret", e))?;
    Ok((value, true))
}

impl StateFiles {
    pub fn load_or_init(dir: impl Into<PathBuf>) -> Result<Self, StateError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| state_err("create state dir", e))?;

        let config_path = dir.join("config.json");
        let config = if config_path.exists() {
            let raw = fs::read_to_string(&config_path).map_err(|e| state_err("read config", e))?;
            serde_json::from_str(&raw).map_err(|e| state_err("parse config.json", e))?
        } else {
            let config = Config::default();
            let raw =
                serde_json::to_string_pretty(&config).map_err(|e| state_err("encode config", e))?;
            write_private(&config_path, raw.as_bytes())
                .map_err(|e| state_err("write config", e))?;
            config
        };

        // URL-safe characters so the passphrase can be typed from the logs without quoting.
        let (passphrase, passphrase_created) = ensure_secret(&dir.join("passphrase"), || {
            format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            )
        })?;
        let (db_password, _) = ensure_secret(&dir.join("db-password"), || {
            uuid::Uuid::new_v4().simple().to_string()
        })?;
        let (token_enc_key, _) = ensure_secret(&dir.join("token-enc-key"), || {
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            base64_encode(&bytes)
        })?;

        Ok(Self {
            dir,
            config,
            passphrase,
            db_password,
            token_enc_key,
            passphrase_created,
        })
    }

    pub fn save_config(&self, config: &Config) -> Result<(), StateError> {
        let raw =
            serde_json::to_string_pretty(config).map_err(|e| state_err("encode config", e))?;
        write_private(&self.dir.join("config.json"), raw.as_bytes())
            .map_err(|e| state_err("write config.json", e))
    }
}

/// Percent-encodes a string for the userinfo part of a PostgreSQL URL.
pub fn urlencode(value: &str) -> String {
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

/// Minimal standard base64 encoder (RFC 4648) for generated secrets and keys.
pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Renders the Caddyfile for the given config by filling the template placed in the
/// caddy-config volume. Exposed for tests.
pub fn render_caddyfile(template: &str, config: &Config) -> Result<String, String> {
    config.validate()?;
    let (global, site) = match config.tls_mode {
        TlsMode::Http | TlsMode::Proxy => {
            let global = "{\n\tadmin off\n\tauto_https off\n\tstorage file_system /var/lib/nodus/caddy\n\n\t# Container-internal port; the master publishes it on the configured host port.\n\thttp_port 8080\n}";
            (global.to_owned(), ":8080".to_owned())
        }
        TlsMode::Auto => {
            // The caddy container runs as root and listens on the standard 80/443 inside;
            // the master maps the configured host ports onto them. Auto TLS needs public
            // reachability on the configured ports for the ACME challenges.
            let email = config.contact_email.trim();
            let email_line = if email.is_empty() {
                String::new()
            } else {
                format!("\n\temail {email}")
            };
            let global = format!(
                "{{\n\tadmin off\n\tstorage file_system /var/lib/nodus/caddy{email_line}\n}}"
            );
            let site = format!("https://{}", config.domain.trim());
            (global, site)
        }
    };
    let rendered = template
        .replace("{{GLOBAL}}", &global)
        .replace("{{SITE}}", &site);
    Ok(rendered)
}

/// Internal Caddy container ports for a config, matching `render_caddyfile`.
pub fn caddy_internal_ports(config: &Config) -> (u16, Option<u16>) {
    match config.tls_mode {
        TlsMode::Http | TlsMode::Proxy => (8080, None),
        TlsMode::Auto => (80, Some(443)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_escapes_userinfo() {
        assert_eq!(urlencode("aB9-._~"), "aB9-._~");
        assert_eq!(urlencode("a/b@c:d"), "a%2Fb%40c%3Ad");
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
    }

    #[test]
    fn config_validation_rejects_bad_values() {
        let mut config = Config::default();
        assert!(config.validate().is_ok());
        config.domain = " ".into();
        assert!(config.validate().is_err());
        let config = Config {
            base_url: "ftp://example".into(),
            ..Config::default()
        };
        assert!(config.validate().is_err());
        let config = Config {
            tls_mode: TlsMode::Auto,
            domain: "nodus.example".into(),
            http_port: 443,
            https_port: 443,
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn argues_about_partial_bootstrap_and_bad_domains() {
        let partial = Config {
            bootstrap_email: "admin@example.test".into(),
            ..Config::default()
        };
        assert!(partial.validate().is_err());
        let full = Config {
            bootstrap_email: "admin@example.test".into(),
            bootstrap_username: "admin".into(),
            bootstrap_password: "secret".into(),
            ..Config::default()
        };
        assert!(full.validate().is_ok());
        let bad_domain = Config {
            domain: "nodus.example:8443".into(),
            ..Config::default()
        };
        assert!(bad_domain.validate().is_err());
    }

    #[test]
    fn config_update_keeps_password_when_blank() {
        let previous = Config {
            bootstrap_password: "secret".into(),
            ..Config::default()
        };
        let update = ConfigUpdate {
            bootstrap_email: "admin@example.test".into(),
            bootstrap_username: "admin".into(),
            ..ConfigUpdate::default()
        };
        assert_eq!(update.apply(&previous).bootstrap_password, "secret");
        let cleared = ConfigUpdate::default().apply(&previous);
        assert_eq!(cleared.bootstrap_password, "");
    }

    #[test]
    fn caddyfile_renders_site_and_global_for_modes() {
        let template = "{{GLOBAL}}\n{{SITE}} {\n}\n";
        let http = Config::default();
        let rendered = render_caddyfile(template, &http).unwrap();
        assert!(rendered.contains("auto_https off"));
        assert!(rendered.contains(":8080 {"));

        let auto = Config {
            domain: "nodus.example".into(),
            tls_mode: TlsMode::Auto,
            ..Config::default()
        };
        let rendered = render_caddyfile(template, &auto).unwrap();
        assert!(!rendered.contains("auto_https off"));
        assert!(rendered.contains("https://nodus.example {"));
    }

    #[test]
    fn caddy_internal_ports_follow_tls_mode() {
        let http = Config::default();
        assert_eq!(caddy_internal_ports(&http), (8080, None));
        let auto = Config {
            domain: "nodus.example".into(),
            tls_mode: TlsMode::Auto,
            ..Config::default()
        };
        assert_eq!(caddy_internal_ports(&auto), (80, Some(443)));
    }

    #[test]
    fn legacy_config_json_defaults_new_master_and_volume_fields() {
        let raw = r#"{"domain":"nodus.example","base_url":"https://nodus.example"}"#;
        let config: Config = serde_json::from_str(raw).unwrap();
        assert_eq!(config.domain, "nodus.example");
        assert_eq!(config.master_image, DEFAULT_MASTER_IMAGE);
        assert_eq!(config.master_image_tag, DEFAULT_MASTER_IMAGE_TAG);
        assert_eq!(
            config.master_image_ref(),
            "ghcr.io/nodus-social/nodus-aio:latest"
        );
        assert!(config.auto_create_volumes);
        assert!(config.allow_master_self_update);
        assert_eq!(config.state_volume, DEFAULT_STATE_VOLUME);
        assert_eq!(config.sockets_volume, DEFAULT_SOCKETS_VOLUME);
        assert_eq!(config.caddy_volume, DEFAULT_CADDY_VOLUME);
        assert_eq!(config.data_volume, DEFAULT_DATA_VOLUME);
        assert_eq!(config.postgres_volume, DEFAULT_POSTGRES_VOLUME);
        assert_eq!(config.caddy_data_volume, DEFAULT_CADDY_DATA_VOLUME);
    }

    #[test]
    fn volume_and_master_image_validation_enforces_rules() {
        assert!(validate_volume_name("v", "nodus-aio_1.data").is_ok());
        assert!(validate_volume_name("v", "").is_err());
        assert!(validate_volume_name("v", "-leading-dash").is_err());
        assert!(validate_volume_name("v", ".leading-dot").is_err());
        assert!(validate_volume_name("v", "_leading-underscore").is_err());
        assert!(validate_volume_name("v", "bad/slash").is_err());
        assert!(validate_volume_name("v", "bad:colon").is_err());
        assert!(validate_volume_name("v", "bad space").is_err());
        assert!(validate_volume_name("v", &"a".repeat(129)).is_err());
        assert!(validate_volume_name("v", &"a".repeat(128)).is_ok());

        let bad_image = Config {
            master_image: "ghcr.io/nodus-social/nodus aio".into(),
            ..Config::default()
        };
        assert!(bad_image.validate().is_err());

        let bad_tag = Config {
            master_image_tag: " ".into(),
            ..Config::default()
        };
        assert!(bad_tag.validate().is_err());
    }
}
