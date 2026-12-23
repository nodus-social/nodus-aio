//! nodus-aio master container: Nextcloud-AIO-style installer for Nodus.
//!
//! It owns the Docker socket, serves the setup wizard and, after the wizard is
//! configured, creates one sibling container per role on the private `nodus-aio-net`
//! bridge. Services talk to the ingress over a shared Unix-socket volume.

mod api;
mod config;
mod docker;
mod stack;

use std::path::PathBuf;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use crate::api::AppState;
use crate::config::StateFiles;
use crate::docker::Docker;

#[tokio::main]
async fn main() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,nodus_aio=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let state_dir = std::env::var("NODUS_AIO_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(config::STATE_DIR));
    let files = match StateFiles::load_or_init(state_dir) {
        Ok(files) => files,
        Err(error) => {
            tracing::error!("cannot load state: {error}");
            std::process::exit(1);
        }
    };
    if files.passphrase_created {
        tracing::info!(
            "generated AIO interface passphrase: {} (stored in {}/passphrase)",
            files.passphrase,
            files.dir.display()
        );
    } else {
        tracing::info!(
            "AIO interface passphrase is stored in {}/passphrase",
            files.dir.display()
        );
    }

    let socket = std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"));
    let docker = match Docker::connect(&socket) {
        Ok(docker) => {
            if let Err(error) = docker.ping().await {
                tracing::warn!(
                    "Docker socket {} is not answering yet: {error}",
                    socket.display()
                );
            }
            docker
        }
        Err(error) => {
            tracing::error!(
                "cannot connect to Docker socket {}: {error}",
                socket.display()
            );
            std::process::exit(1);
        }
    };

    let state = AppState::new(files, docker);
    let bind = std::env::var("NODUS_AIO_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
    let listener = match TcpListener::bind(&bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("cannot bind {bind}: {error}");
            std::process::exit(1);
        }
    };
    tracing::info!("nodus-aio interface listening on http://{bind}");

    if let Err(error) = axum::serve(listener, api::router(state)).await {
        tracing::error!("server stopped: {error}");
        std::process::exit(1);
    }
}
