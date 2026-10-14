//! `zk-server` binary. Configuration via environment variables:
//!
//! - `ZK_SERVER_ADDR` — bind address (default `127.0.0.1:8080`; use
//!   `0.0.0.0:8080` to reach it from a phone on the LAN).
//! - `ZK_CORS_ORIGINS` — comma-separated allowed origins (default: the Vite
//!   dev server and the Capacitor Android/iOS webview origins).
//! - `ZK_STATIC_DIR` — if set, also serve the built frontend from this
//!   directory (e.g. `frontend/dist`) so one process runs the whole system.

use anyhow::Context;
use axum::http::{header, HeaderValue, Method};
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
};

use zk_server::{authority::Authority, router, schema::demo_schema, AppState};

const DEFAULT_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_CORS_ORIGINS: &str =
    "http://localhost:5173,http://127.0.0.1:5173,https://localhost,capacitor://localhost";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let addr = std::env::var("ZK_SERVER_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.into());
    let origins = std::env::var("ZK_CORS_ORIGINS").unwrap_or_else(|_| DEFAULT_CORS_ORIGINS.into());

    let authority = Authority::generate(demo_schema()).context("authority key generation")?;
    let mut app = router(AppState::new(authority));

    if let Ok(dir) = std::env::var("ZK_STATIC_DIR") {
        let index = std::path::Path::new(&dir).join("index.html");
        app = app.fallback_service(ServeDir::new(&dir).fallback(ServeFile::new(index)));
        println!("serving frontend from {dir}");
    }

    let allowed: Vec<HeaderValue> = origins
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(HeaderValue::from_str)
        .collect::<Result<_, _>>()
        .context("ZK_CORS_ORIGINS contains an invalid origin")?;
    let cors = CorsLayer::new()
        .allow_origin(allowed)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE]);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    println!("zk-server listening on http://{addr} (fresh Authority keys generated)");

    axum::serve(listener, app.layer(cors))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
