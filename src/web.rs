//! Web UI: axum on a loopback port, static assets embedded at build time,
//! and a WebSocket that pushes every stored round.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use tokio::sync::broadcast;

use crate::live::LiveState;

/// Shared web state: the live view plus the bus every round is published to.
/// The message on the bus is already serialized JSON, so each round is
/// encoded once no matter how many browsers are attached.
#[derive(Clone)]
pub struct AppState {
    pub live: Arc<Mutex<LiveState>>,
    pub events: broadcast::Sender<String>,
}

#[derive(RustEmbed)]
#[folder = "frontend/dist"]
struct Assets;

/// The coarse world basemap, vendored into the repo (see
/// assets/basemap/README.md). The PMTiles client reads it with HTTP
/// range requests, so the handler answers 206 slices.
#[derive(RustEmbed)]
#[folder = "assets/basemap"]
struct Basemap;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/targets", get(api_targets))
        .route("/basemap/world.pmtiles", get(basemap))
        .route("/ws", get(ws_upgrade))
        .fallback(static_file)
        .with_state(state)
}

async fn index() -> Response {
    match Assets::get("index.html") {
        Some(file) => no_cache("text/html; charset=utf-8", &file.data),
        None => no_cache(
            "text/plain; charset=utf-8",
            "the UI is not built; run `make frontend` and restart hoptic".as_bytes(),
        ),
    }
}

/// Serve the embedded basemap. `Range: bytes=a-b` is answered with 206 and
/// a single slice, which is all the PMTiles client uses. Unsupported range
/// forms fall back to the full body, which is valid HTTP.
async fn basemap(request: Request<Body>) -> Response {
    let Some(file) = Basemap::get("world.pmtiles") else {
        return (StatusCode::NOT_FOUND, "no basemap in this build").into_response();
    };
    let data = file.data;
    let total = data.len();
    let mut response = Response::new(Body::from(data.clone()));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    headers.insert(
        header::CACHE_CONTROL,
        "public, max-age=86400".parse().unwrap(),
    );
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_byte_range);
    let Some((start, end)) = range.map(|(start, end)| (start, end.min(total - 1))) else {
        return response;
    };
    if start >= total {
        let mut unsatisfiable = Response::new(Body::empty());
        *unsatisfiable.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
        unsatisfiable.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes */{total}").parse().unwrap(),
        );
        return unsatisfiable;
    }
    *response.body_mut() = Body::from(data[start..=end].to_vec());
    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_RANGE,
        format!("bytes {start}-{end}/{total}").parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        format!("{}", end - start + 1).parse().unwrap(),
    );
    response
}

/// Parse `bytes=a-b` or `bytes=a-`. Returns `None` for anything else.
fn parse_byte_range(value: &str) -> Option<(usize, usize)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    if start.is_empty() {
        // Suffix ranges (last N bytes) are not used by the PMTiles client.
        return None;
    }
    let start: usize = start.parse().ok()?;
    let end: usize = if end.is_empty() {
        usize::MAX
    } else {
        end.parse().ok()?
    };
    (end >= start).then_some((start, end))
}

/// Any other path is looked up in the embedded build output: Vite's
/// fingerprinted assets, the favicon, and everything else it emits.
async fn static_file(request: Request<Body>) -> Response {
    let path = request.uri().path().trim_start_matches('/');
    match Assets::get(path) {
        Some(file) => (
            [
                (header::CONTENT_TYPE, content_type(path)),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            file.data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn api_targets(State(state): State<AppState>) -> Response {
    let json = state
        .live
        .lock()
        .expect("live state poisoned")
        .snapshot_json();
    (
        [(header::CONTENT_TYPE, "application/json")],
        [(header::CACHE_CONTROL, "no-store")],
        json,
    )
        .into_response()
}

async fn ws_upgrade(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| ws_loop(state, socket))
}

async fn ws_loop(state: AppState, socket: WebSocket) {
    let mut events = state.events.subscribe();
    let (mut sender, mut receiver) = socket.split();
    let snapshot = state
        .live
        .lock()
        .expect("live state poisoned")
        .snapshot_json();
    if sender.send(Message::Text(snapshot.into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            from_client = receiver.next() => match from_client {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(Message::Ping(payload))) => {
                    if sender.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(_)) => {}
            },
            event = events.recv() => match event {
                Ok(json) => {
                    if sender.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // The client fell behind. Catch it up in one move
                    // instead of replaying a partial history.
                    let snapshot = state
                        .live
                        .lock()
                        .expect("live state poisoned")
                        .snapshot_json();
                    if sender.send(Message::Text(snapshot.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
        }
    }
    let _ = sender.close().await;
}

fn no_cache(content_type: &str, body: &[u8]) -> Response {
    (
        [(header::CONTENT_TYPE, content_type)],
        [(header::CACHE_CONTROL, "no-cache")],
        body.to_vec(),
    )
        .into_response()
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::{LiveState, TargetInfo};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn info(host: &str) -> TargetInfo {
        TargetInfo {
            id: format!("{host}|icmp|0"),
            host: host.to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            round_ms: 30_000,
            probed_addr: None,
        }
    }

    #[tokio::test]
    async fn api_targets_serves_the_live_snapshot() {
        let state = AppState {
            live: Arc::new(Mutex::new(LiveState::new())),
            events: broadcast::channel(8).0,
        };
        state
            .live
            .lock()
            .unwrap()
            .set_targets(vec![info("1.1.1.1")]);
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/targets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["type"], "snapshot");
        assert_eq!(json["targets"][0]["host"], "1.1.1.1");
        assert_eq!(json["targets"][0]["rounds"], serde_json::json!([]));
        assert!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("no-store"),
            "live data is never cached"
        );
    }

    #[tokio::test]
    async fn index_answers_even_without_the_frontend_built() {
        let response = router(AppState {
            live: Arc::new(Mutex::new(LiveState::new())),
            events: broadcast::channel(8).0,
        })
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        assert!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("no-cache"),
            "index is revalidated on every load"
        );
    }

    #[tokio::test]
    async fn unknown_assets_are_not_found() {
        let response = router(AppState {
            live: Arc::new(Mutex::new(LiveState::new())),
            events: broadcast::channel(8).0,
        })
        .oneshot(
            Request::builder()
                .uri("/assets/does-not-exist.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn basemap_serves_range_slices_for_pmtiles_reads() {
        let request = |range: Option<&str>| {
            let mut builder = Request::builder().uri("/basemap/world.pmtiles");
            if let Some(range) = range {
                builder = builder.header("range", range);
            }
            builder.body(Body::empty()).unwrap()
        };
        let app = || {
            router(AppState {
                live: Arc::new(Mutex::new(LiveState::new())),
                events: broadcast::channel(8).0,
            })
        };

        // A full read answers 200 with the total length.
        let response = app().oneshot(request(None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let total = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .len();

        // A slice answers 206 with exactly the requested bytes.
        let response = app().oneshot(request(Some("bytes=0-99"))).await.unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|value| value.to_str().ok()),
            Some(&*format!("bytes 0-99/{total}"))
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 100);

        // An open-ended range clamps to the end of the file.
        let response = app()
            .oneshot(request(Some(&format!("bytes={}-", total - 10))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 10);

        // A start past the end is refused, suffix ranges are ignored
        // (the full body is a valid answer).
        let response = app()
            .oneshot(request(Some(&format!("bytes={}-", total + 1))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let response = app().oneshot(request(Some("bytes=-50"))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn byte_range_parsing_rejects_unsupported_forms() {
        assert_eq!(parse_byte_range("bytes=0-99"), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=512-"), Some((512, usize::MAX)));
        assert_eq!(parse_byte_range("bytes=100-50"), None);
        assert_eq!(parse_byte_range("bytes=-50"), None);
        assert_eq!(parse_byte_range("bytes=abc-def"), None);
        assert_eq!(parse_byte_range("items=0-99"), None);
        assert_eq!(parse_byte_range("bytes=0-99,200-300"), None);
    }

    #[test]
    fn content_types_cover_the_assets_vite_emits() {
        assert_eq!(
            content_type("assets/index-Bsd3.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("assets/index.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("favicon.svg"), "image/svg+xml");
        assert_eq!(content_type("no-extension"), "application/octet-stream");
    }
}
