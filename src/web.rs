//! Local web control panel: one embedded page + a small JSON API.
//!
//! Security: the panel listens on 127.0.0.1 only. Every request must carry our own
//! Host header (blocks DNS rebinding) and every POST a secret token in `X-Token`
//! (a custom header, so other websites can't send it cross-origin).

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::engine::{App, Job};
use crate::settings::{Camera, parse_camera_list};

const INDEX: &str = include_str!("../web/index.html");
const ICON: &[u8] = include_bytes!("../assets/icon.ico");

#[derive(Clone)]
struct Web {
    app: Arc<App>,
    token: Arc<String>,
    page: Arc<String>,
    hosts: Arc<Vec<String>>,
}

pub fn router(app: Arc<App>, token: String, port: u16) -> Router {
    let web = Web {
        app,
        page: Arc::new(INDEX.replace("__TOKEN__", &token)),
        token: Arc::new(token),
        hosts: Arc::new(vec![
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]),
    };
    Router::new()
        .route("/", get(index))
        .route("/favicon.ico", get(favicon))
        .route("/api/ping", get(|| async { "QuantumGate" }))
        .route("/api/state", get(state))
        .route("/metrics", get(metrics))
        .route("/api/start", post(start))
        .route("/api/stop", post(stop))
        .route("/api/cameras/add", post(add_camera))
        .route("/api/cameras/import", post(import_cameras))
        .route("/api/cameras/remove", post(remove_camera))
        .route("/api/settings", post(update_settings))
        .route("/api/password/new", post(new_password))
        .route("/api/quit", post(quit))
        .layer(middleware::from_fn_with_state(web.clone(), guard))
        .with_state(web)
}

async fn guard(State(w): State<Web>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if !w.hosts.iter().any(|h| h == host) {
        return (StatusCode::FORBIDDEN, "forbidden host").into_response();
    }
    if req.method() == Method::POST {
        let given = req
            .headers()
            .get("x-token")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(given.as_bytes(), w.token.as_bytes()) {
            return (StatusCode::FORBIDDEN, "bad token").into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "cache-control", "no-store");
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'",
    );
    resp
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn reply<T: serde::Serialize>(r: Result<T, String>) -> Response {
    match r {
        Ok(v) => Json(json!({"ok": true, "result": v})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e})),
        )
            .into_response(),
    }
}

async fn index(State(w): State<Web>) -> Html<String> {
    Html(w.page.as_str().to_owned())
}

async fn favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/x-icon")], ICON)
}

async fn state(State(w): State<Web>, Query(q): Query<HashMap<String, String>>) -> Json<Value> {
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    Json(w.app.state(after))
}

async fn metrics(State(w): State<Web>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        w.app.metrics(),
    )
}

async fn start(State(w): State<Web>) -> Response {
    reply(w.app.run(Job::Start))
}

async fn stop(State(w): State<Web>) -> Response {
    reply(w.app.run(Job::Stop))
}

async fn add_camera(State(w): State<Web>, Json(cam): Json<Camera>) -> Response {
    reply(w.app.add_cameras(vec![cam]))
}

#[derive(Deserialize)]
struct ImportReq {
    text: String,
}

async fn import_cameras(State(w): State<Web>, Json(req): Json<ImportReq>) -> Response {
    let (cams, errors) = parse_camera_list(&req.text);
    if !errors.is_empty() {
        return reply::<()>(Err(errors
            .into_iter()
            .take(5)
            .collect::<Vec<_>>()
            .join("; ")));
    }
    if cams.is_empty() {
        return reply::<()>(Err("No cameras found in the text.".into()));
    }
    reply(w.app.add_cameras(cams))
}

#[derive(Deserialize)]
struct IndexReq {
    index: usize,
}

async fn remove_camera(State(w): State<Web>, Json(req): Json<IndexReq>) -> Response {
    reply(w.app.remove_camera(req.index))
}

async fn update_settings(State(w): State<Web>, Json(patch): Json<Value>) -> Response {
    reply(w.app.update_settings(&patch))
}

async fn new_password(State(w): State<Web>) -> Response {
    reply(w.app.new_password())
}

async fn quit(State(w): State<Web>) -> Response {
    w.app.quit.notify_one();
    reply(Ok(()))
}
