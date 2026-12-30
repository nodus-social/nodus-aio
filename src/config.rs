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

pub const DEFAULT_POSTGRES_PORT: u16 = 5432;
pub const DEFAULT_POSTGRES_DB: &str = "nodus";
pub const DEFAULT_POSTGRES_USER: &str = "nodus";
pub const DEFAULT_POSTGRES_SSL_MODE: &str = "prefer";
pub const ALLOWED_SSL_MODES: [&str; 6] = [
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

fn default_true() -> bool {
    true
}

/// External PostgreSQL connection settings used when `services.postgres.managed` is false.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ExternalPostgres {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub ssl_mode: String,
}

impl Default for ExternalPostgres {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: DEFAULT_POSTGRES_PORT,
            database: DEFAULT_POSTGRES_DB.to_owned(),
            username: DEFAULT_POSTGRES_USER.to_owned(),
            password: String::new(),
            ssl_mode: DEFAULT_POSTGRES_SSL_MODE.to_owned(),
        }
    }
}

/// Redacted view of `ExternalPostgres`; password is write-only.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExternalPostgresView {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password_set: bool,
    pub ssl_mode: String,
}

/// Editable external Postgres payload. Empty password keeps the stored secret when host is set.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ExternalPostgresUpdate {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub ssl_mode: String,
}

impl Default for ExternalPostgresUpdate {
    fn default() -> Self {
        let d = ExternalPostgres::default();
        Self {
            host: d.host,
            port: d.port,
            database: d.database,
            username: d.username,
            password: String::new(),
            ssl_mode: d.ssl_mode,
        }
    }
}

/// Per-role ownership mode and optional external upstream/telemetry endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServiceConfig {
    #[serde(default = "default_true")]
    pub managed: bool,
    pub external_url: String,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            managed: true,
            external_url: String::new(),
        }
    }
}

/// Managed vs. unmanaged overrides for every stack role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ServicesConfig {
    pub postgres: ServiceConfig,
    pub api: ServiceConfig,
    pub media: ServiceConfig,
    pub feed: ServiceConfig,
    pub scan: ServiceConfig,
    pub prune: ServiceConfig,
    pub calc: ServiceConfig,
    pub web: ServiceConfig,
    pub caddy: ServiceConfig,
}

impl ServicesConfig {
    pub fn get(&self, role: &str) -> Option<&ServiceConfig> {
        match role {
            "postgres" => Some(&self.postgres),
            "api" => Some(&self.api),
            "media" => Some(&self.media),
            "feed" => Some(&self.feed),
            "scan" => Some(&self.scan),
            "prune" => Some(&self.prune),
            "calc" => Some(&self.calc),
            "web" => Some(&self.web),
            "caddy" => Some(&self.caddy),
            _ => None,
        }
    }

    pub fn is_managed(&self, role: &str) -> bool {
        self.get(role).map(|s| s.managed).unwrap_or(false)
    }

    pub fn external_url(&self, role: &str) -> &str {
        self.get(role).map(|s| s.external_url.trim()).unwrap_or("")
    }

    pub fn all_roles(&self) -> [(&'static str, &ServiceConfig); 9] {
        [
            ("postgres", &self.postgres),
            ("api", &self.api),
            ("media", &self.media),
            ("feed", &self.feed),
            ("scan", &self.scan),
            ("prune", &self.prune),
            ("calc", &self.calc),
            ("web", &self.web),
            ("caddy", &self.caddy),
        ]
    }

    pub fn any_managed(&self) -> bool {
        self.all_roles().iter().any(|(_, s)| s.managed)
    }

    pub fn any_backend_managed(&self) -> bool {
        ["api", "media", "feed", "scan", "prune", "calc"]
            .iter()
            .any(|role| self.is_managed(role))
    }
}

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
    pub services: ServicesConfig,
    pub external_postgres: ExternalPostgres,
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
            services: ServicesConfig::default(),
            external_postgres: ExternalPostgres::default(),
        }
    }
}

fn has_forbidden_config_chars(value: &str) -> bool {
    value.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '{' | '}' | '"' | '`' | '\\' | ';' | '\'')
    })
}

pub fn validate_ssl_mode(mode: &str) -> Result<(), String> {
    let mode = mode.trim();
    if ALLOWED_SSL_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(format!(
            "external_postgres.ssl_mode must be one of: {}",
            ALLOWED_SSL_MODES.join(", ")
        ))
    }
}

fn validate_postgres_host(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("external_postgres.host must not be empty when postgres is unmanaged".into());
    }
    if has_forbidden_config_chars(trimmed)
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err("external_postgres.host must be a hostname or IP address".into());
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err("external_postgres.host must not be empty".into());
    }
    if inner.contains(':') {
        inner
            .parse::<std::net::Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| "external_postgres.host is not a valid IPv6 address".into())
    } else if inner
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !inner.starts_with('.')
        && !inner.ends_with('.')
        && !inner.contains("..")
    {
        Ok(())
    } else {
        Err("external_postgres.host must be a valid hostname or IP address".into())
    }
}

pub fn format_host_for_url(host: &str) -> String {
    let trimmed = host.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.contains(':') {
        format!("[{inner}]")
    } else {
        inner.to_owned()
    }
}

/// Parses `http(s)://host[:port][/path]`, `[ipv6]:port`, or `host:port` into `(host, port)`.
pub fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("endpoint must not be empty".into());
    }
    if has_forbidden_config_chars(trimmed) {
        return Err("endpoint must not contain whitespace, control characters, quotes, backticks, braces, semicolons, or backslashes".into());
    }

    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (Some(80u16), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (Some(443u16), r)
    } else if trimmed.contains("://") {
        return Err("endpoint scheme must be http:// or https://".into());
    } else {
        (None, trimmed)
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("endpoint must include a host".into());
    }
    if authority.contains('@') {
        return Err("endpoint must not embed credentials".into());
    }

    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("endpoint has an unclosed '[' in IPv6 address".into());
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("endpoint has an invalid IPv6 address".into());
        }
        if tail.is_empty() {
            (ipv6.to_owned(), None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (ipv6.to_owned(), Some(p))
        } else {
            return Err("endpoint has unexpected characters after IPv6 address".into());
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 endpoints must be wrapped in brackets, e.g. [::1]:3001".into());
        }
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if host.is_empty() {
        return Err("endpoint must include a host".into());
    }
    if !host.contains(':')
        && (!host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains(".."))
    {
        return Err("endpoint host must be a valid hostname or IP address".into());
    }

    let port = match (port_str, default_port) {
        (Some(p), _) => {
            if p.is_empty() {
                return Err("endpoint port must not be empty".into());
            }
            let parsed = p
                .parse::<u16>()
                .map_err(|_| "endpoint port must be a number between 1 and 65535".to_owned())?;
            if parsed == 0 {
                return Err("endpoint port must be between 1 and 65535".into());
            }
            parsed
        }
        (None, Some(def)) => def,
        (None, None) => {
            return Err("endpoint must specify a port (host:port) or scheme (http(s)://...)".into())
        }
    };

    Ok((host, port))
}

pub fn validate_external_url(role: &str, raw: &str) -> Result<(), String> {
    parse_host_port(raw)
        .map(|_| ())
        .map_err(|e| format!("{role} external_url: {e}"))
}

/// Normalizes an external endpoint for HTTP probing (`host:port` becomes `http://host:port`).
pub fn normalize_http_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    }
}

/// Formats an external endpoint for a Caddy `reverse_proxy` directive.
pub fn caddy_upstream(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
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
        if let Err(errors) = self.validate_deployment_completeness() {
            return Err(errors.join("; "));
        }
        Ok(())
    }

    /// Checks static completeness rules for managed/unmanaged services and returns every error.
    pub fn validate_deployment_completeness(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if !self.services.any_managed() {
            errors.push("at least one service must be managed by AIO".to_owned());
        }
        if !self.services.postgres.managed {
            if let Err(e) = validate_postgres_host(&self.external_postgres.host) {
                errors.push(e);
            }
            if self.external_postgres.port == 0 {
                errors.push(
                    "external_postgres.port must be between 1 and 65535 when postgres is unmanaged"
                        .to_owned(),
                );
            }
            let db = self.external_postgres.database.trim();
            if db.is_empty() || has_forbidden_config_chars(db) {
                errors.push(
                    "external_postgres.database must be non-empty and contain no whitespace or control characters"
                        .to_owned(),
                );
            }
            let user = self.external_postgres.username.trim();
            if user.is_empty() || has_forbidden_config_chars(user) {
                errors.push(
                    "external_postgres.username must be non-empty and contain no whitespace or control characters"
                        .to_owned(),
                );
            }
            if let Err(e) = validate_ssl_mode(&self.external_postgres.ssl_mode) {
                errors.push(e);
            }
        }
        for role in ["api", "media", "feed", "web"] {
            if !self.services.is_managed(role) {
                let url = self.services.external_url(role);
                if url.is_empty() {
                    errors.push(format!("{role} is unmanaged and requires an external_url"));
                } else if let Err(e) = validate_external_url(role, url) {
                    errors.push(e);
                }
            }
        }
        for role in ["scan", "prune", "calc", "caddy"] {
            if !self.services.is_managed(role) {
                let url = self.services.external_url(role);
                if !url.is_empty() {
                    if let Err(e) = validate_external_url(role, url) {
                        errors.push(e);
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Database connection string for managed or external PostgreSQL.
    pub fn database_url(&self, secrets: &StateFiles) -> String {
        if self.services.postgres.managed {
            return format!(
                "postgres://nodus:{}@nodus-aio-postgres:5432/nodus",
                urlencode(&secrets.db_password)
            );
        }
        let pg = &self.external_postgres;
        let user = urlencode(pg.username.trim());
        let auth = if pg.password.is_empty() {
            user
        } else {
            format!("{user}:{}", urlencode(&pg.password))
        };
        let host = format_host_for_url(&pg.host);
        let db = urlencode(pg.database.trim());
        let ssl_mode = pg.ssl_mode.trim();
        format!(
            "postgres://{auth}@{host}:{}/{db}?sslmode={}",
            pg.port,
            urlencode(ssl_mode)
        )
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
            services: self.services.clone(),
            external_postgres: ExternalPostgresView {
                host: self.external_postgres.host.clone(),
                port: self.external_postgres.port,
                database: self.external_postgres.database.clone(),
                username: self.external_postgres.username.clone(),
                password_set: !self.external_postgres.password.is_empty(),
                ssl_mode: self.external_postgres.ssl_mode.clone(),
            },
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
    pub services: ServicesConfig,
    pub external_postgres: ExternalPostgresView,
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
    pub services: Option<ServicesConfig>,
    pub external_postgres: Option<ExternalPostgresUpdate>,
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
            services: None,
            external_postgres: None,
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
        let services = self.services.unwrap_or_else(|| previous.services.clone());
        let external_postgres = match self.external_postgres {
            Some(upd) => {
                let host = upd.host.trim().to_owned();
                let password = if host.is_empty() {
                    String::new()
                } else if upd.password.is_empty() {
                    previous.external_postgres.password.clone()
                } else {
                    upd.password
                };
                let ssl_mode = if upd.ssl_mode.trim().is_empty() {
                    DEFAULT_POSTGRES_SSL_MODE.to_owned()
                } else {
                    upd.ssl_mode.trim().to_owned()
                };
                ExternalPostgres {
                    host,
                    port: upd.port,
                    database: upd.database.trim().to_owned(),
                    username: upd.username.trim().to_owned(),
                    password,
                    ssl_mode,
                }
            }
            None => previous.external_postgres.clone(),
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
            services,
            external_postgres,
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
    let upstream = |role: &str, socket_name: &str| -> String {
        if config.services.is_managed(role) {
            format!("unix/{SOCKET_DIR}/{socket_name}")
        } else {
            caddy_upstream(config.services.external_url(role))
        }
    };
    let rendered = template
        .replace("{{GLOBAL}}", &global)
        .replace("{{SITE}}", &site)
        .replace("{{WEB_UPSTREAM}}", &upstream("web", "shell.sock"))
        .replace("{{API_UPSTREAM}}", &upstream("api", "api.sock"))
        .replace("{{MEDIA_UPSTREAM}}", &upstream("media", "media.sock"))
        .replace("{{FEED_UPSTREAM}}", &upstream("feed", "feed.sock"));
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

    #[test]
    fn unmanaged_postgres_builds_encoded_url_and_redacts_password() {
        let mut config = Config::default();
        config.services.postgres.managed = false;
        config.external_postgres = ExternalPostgres {
            host: "2001:db8::1".into(),
            port: 5433,
            database: "nodus_prod".into(),
            username: "app@user".into(),
            password: "s/ecret:pw!".into(),
            ssl_mode: "require".into(),
        };
        let secrets = StateFiles {
            dir: PathBuf::from("/tmp/nodus-aio-test"),
            config: config.clone(),
            passphrase: "pass".into(),
            db_password: "ignored".into(),
            token_enc_key: "key".into(),
            passphrase_created: false,
        };
        assert!(config.validate().is_ok());
        assert_eq!(
            config.database_url(&secrets),
            "postgres://app%40user:s%2Fecret%3Apw%21@[2001:db8::1]:5433/nodus_prod?sslmode=require"
        );
        let view = config.redacted();
        assert!(view.external_postgres.password_set);
        // Whitespace in database name is rejected by validation, though database_url encodes it.
        config.external_postgres.database = "nodus prod".into();
        assert!(config.validate().is_err());
        assert!(config.database_url(&secrets).contains("/nodus%20prod?"));
    }

    #[test]
    fn external_postgres_validation_and_password_preservation() {
        let mut previous = Config::default();
        previous.services.postgres.managed = false;
        previous.external_postgres = ExternalPostgres {
            host: "10.0.1.8".into(),
            port: 5432,
            database: "nodus".into(),
            username: "nodus".into(),
            password: "keep-me".into(),
            ssl_mode: "prefer".into(),
        };

        // Omitting external_postgres preserves existing values.
        let untouched = ConfigUpdate::default().apply(&previous);
        assert_eq!(untouched.external_postgres.password, "keep-me");
        assert!(!untouched.services.postgres.managed);

        // Blank password with non-empty host keeps previous password.
        let updated = ConfigUpdate {
            external_postgres: Some(ExternalPostgresUpdate {
                host: "10.0.1.9".into(),
                port: 5432,
                database: "nodus".into(),
                username: "nodus".into(),
                password: String::new(),
                ssl_mode: "require".into(),
            }),
            ..ConfigUpdate::default()
        }
        .apply(&previous);
        assert_eq!(updated.external_postgres.host, "10.0.1.9");
        assert_eq!(updated.external_postgres.password, "keep-me");
        assert_eq!(updated.external_postgres.ssl_mode, "require");

        // Invalid ssl_mode fails.
        let mut bad = updated.clone();
        bad.external_postgres.ssl_mode = "insecure".into();
        assert!(bad.validate().is_err());

        // Missing host fails.
        bad.external_postgres.ssl_mode = "prefer".into();
        bad.external_postgres.host = "".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn completeness_rejects_all_unmanaged_and_missing_core_urls() {
        let mut config = Config::default();
        config.services.api.managed = false;
        let errs = config.validate_deployment_completeness().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("api is unmanaged")));

        config.services.api.external_url = "10.0.1.18:3001".into();
        assert!(config.validate_deployment_completeness().is_ok());

        // Reject Caddyfile injection attempts.
        config.services.api.external_url = "10.0.1.18:3001 } evil {".into();
        assert!(config.validate_deployment_completeness().is_err());

        // Reject all 9 roles unmanaged.
        let mut all_ext = Config::default();
        all_ext.services.postgres.managed = false;
        all_ext.external_postgres.host = "10.0.1.8".into();
        for (role, url) in [
            ("api", "10.0.1.18:3001"),
            ("media", "10.0.1.18:3003"),
            ("feed", "10.0.1.18:3002"),
            ("web", "10.0.1.18:3000"),
        ] {
            match role {
                "api" => {
                    all_ext.services.api.managed = false;
                    all_ext.services.api.external_url = url.into();
                }
                "media" => {
                    all_ext.services.media.managed = false;
                    all_ext.services.media.external_url = url.into();
                }
                "feed" => {
                    all_ext.services.feed.managed = false;
                    all_ext.services.feed.external_url = url.into();
                }
                "web" => {
                    all_ext.services.web.managed = false;
                    all_ext.services.web.external_url = url.into();
                }
                _ => {}
            }
        }
        all_ext.services.scan.managed = false;
        all_ext.services.prune.managed = false;
        all_ext.services.calc.managed = false;
        all_ext.services.caddy.managed = false;
        let errs = all_ext.validate_deployment_completeness().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.contains("at least one service must be managed")));
    }

    #[test]
    fn caddyfile_renders_managed_sockets_and_unmanaged_upstreams() {
        let template =
            "w={{WEB_UPSTREAM}} a={{API_UPSTREAM}} m={{MEDIA_UPSTREAM}} f={{FEED_UPSTREAM}}";
        let mut config = Config::default();
        let rendered = render_caddyfile(template, &config).unwrap();
        assert_eq!(
            rendered,
            "w=unix//var/run/app/shell.sock a=unix//var/run/app/api.sock m=unix//var/run/app/media.sock f=unix//var/run/app/feed.sock"
        );

        config.services.api.managed = false;
        config.services.api.external_url = "10.0.1.18:3001/".into();
        config.services.media.managed = false;
        config.services.media.external_url = "https://media.example.test/".into();
        let rendered = render_caddyfile(template, &config).unwrap();
        assert_eq!(
            rendered,
            "w=unix//var/run/app/shell.sock a=10.0.1.18:3001 m=https://media.example.test f=unix//var/run/app/feed.sock"
        );
    }

    #[test]
    fn legacy_config_json_defaults_services_to_managed() {
        let raw = r#"{"domain":"nodus.example","base_url":"https://nodus.example"}"#;
        let config: Config = serde_json::from_str(raw).unwrap();
        for (_, svc) in config.services.all_roles() {
            assert!(svc.managed);
        }
        assert_eq!(config.external_postgres.port, 5432);
        assert_eq!(config.external_postgres.database, "nodus");
        assert_eq!(config.external_postgres.username, "nodus");
        assert_eq!(config.external_postgres.ssl_mode, "prefer");
    }
}
