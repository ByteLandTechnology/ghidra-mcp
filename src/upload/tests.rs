// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Upload preparation through HTTP and legacy SSE, without Ghidra processes.

use super::*;
use crate::{mcp::ToolServer, mcp_http, tools::Daemon};
use axum::{extract::Request, http::Method, Router};
use rmcp::{
    model::{CallToolRequestParams, CallToolResult},
    ServiceExt as _,
};
use serde_json::Map;
use tower::ServiceExt;

/// Makes a tool server with isolated upload credentials and no Ghidra processes.
fn test_server() -> (tempfile::TempDir, ToolServer) {
    let root = tempfile::tempdir().unwrap();
    let state = crate::state::test_state(root.path());
    fs::create_dir_all(&state.paths.tmp_dir).unwrap();
    let uploads =
        UploadService::new(state.clone(), authorities(), CancellationToken::new()).unwrap();
    let control = crate::tools::Control::default();
    (
        root,
        ToolServer::local(Daemon {
            state,
            uploads,
            control,
        }),
    )
}

/// Returns the permitted listener authorities.
fn authorities() -> [String; 2] {
    ["127.0.0.1:18489".to_string(), "localhost:18489".to_string()]
}

/// Makes an HTTP request with the required MCP headers.
fn request(method: Method, path: &str, body: &Value) -> Request {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", "2024-11-05")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Makes a valid upload preparation message.
fn prepare(id: u32) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {
            "name": "ghidra_upload",
            "arguments": {
                "operation": "prepare",
                "md5": "0123456789abcdef0123456789abcdef",
                "params": { "fileName": "program.bin", "size": 1024 }
            }
        }
    })
}

/// Checks the upload URL and the other required response fields.
fn check_result(response: &Value, expected_url: &str) {
    assert!(response.get("error").is_none(), "{response}");
    let result = &response["result"];
    assert_ne!(result["isError"], true, "{result}");
    let upload = &result["structuredContent"];
    let text = result["content"][0]["text"].as_str().unwrap();
    let text_result: Value = serde_json::from_str(text).unwrap();
    assert_eq!(&text_result, upload);
    assert_eq!(upload["url"], expected_url);
    assert_eq!(upload["method"], "POST");
    assert_eq!(
        upload["headers"]["Content-Type"],
        "application/octet-stream"
    );
    assert!(upload["headers"]["Authorization"]
        .as_str()
        .unwrap()
        .starts_with("Bearer "));
    assert!(upload["expiresAt"].as_u64().is_some());
}

/// Calls a tool through an external MCP client connection.
async fn external_mcp_call(
    server: &ToolServer,
    name: &str,
    arguments: Map<String, Value>,
) -> CallToolResult {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = server.clone();
    let server_task = tokio::spawn(async move {
        let service = server.serve(server_io).await.unwrap();
        let _ = service.waiting().await;
    });
    let client = ().serve(client_io).await.unwrap();
    let params = CallToolRequestParams::new(name.to_string()).with_arguments(arguments);
    let result = client.peer().call_tool(params).await.unwrap();
    drop(client);
    let _ = server_task.await;
    result
}

/// Makes sure that text-only MCP clients can read tool data and errors.
#[tokio::test]
async fn text_content_contains_tool_results() {
    let (_root, server) = test_server();
    for (name, arguments, is_error) in [
        ("ghidra_help", Map::new(), false),
        ("unknown_tool", Map::new(), true),
    ] {
        let internal = server.call(name.into(), arguments.clone()).await;
        assert_eq!(internal.is_error == Some(true), is_error);
        assert_eq!(internal.content, Vec::new());

        let result = external_mcp_call(&server, name, arguments).await;
        assert_eq!(result.is_error == Some(true), is_error);
        let text = &result.content[0].as_text().unwrap().text;
        let content: Value = serde_json::from_str(text).unwrap();
        assert_eq!(Some(content), result.structured_content);
        assert_eq!(result.structured_content, internal.structured_content);
    }
}

/// Makes sure that concurrent HTTP calls use their own public address.
#[tokio::test]
async fn returns_absolute_upload_urls_over_http() {
    let (_root, server) = test_server();
    let app = mcp_http::router(server.clone(), authorities(), CancellationToken::new());
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[], "http://127.0.0.1:18489/upload"),
        (
            &[("referer", "https://first.example/ghidra/mcp?secret=value")],
            "https://first.example/ghidra/upload",
        ),
        (
            &[
                ("x-forwarded-host", "second.example"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-prefix", "/reverse"),
                ("referer", "https://client.example/chat"),
            ],
            "https://second.example/reverse/upload",
        ),
    ];
    futures::future::join_all(cases.iter().map(|(headers, expected)| {
        let app = app.clone();
        async move {
            let mut request = request(Method::POST, "/mcp", &prepare(1));
            for (name, value) in *headers {
                request.headers_mut().insert(
                    name.parse::<header::HeaderName>().unwrap(),
                    value.parse().unwrap(),
                );
            }
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            check_result(&serde_json::from_slice(&body).unwrap(), expected);
        }
    }))
    .await;

    let arguments = prepare(1)["params"]["arguments"]
        .as_object()
        .unwrap()
        .clone();
    let result = external_mcp_call(&server, "ghidra_upload", arguments).await;
    let structured = result.structured_content.unwrap();
    assert_eq!(structured["url"], "upload");
    let content: Value = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(content, structured);
}

/// Returns the data from the next SSE event.
async fn next_event(stream: &mut BodyDataStream) -> String {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let bytes = stream.next().await.unwrap().unwrap();
            let event = String::from_utf8(bytes.to_vec()).unwrap();
            if let Some(data) = event.lines().find_map(|line| line.strip_prefix("data: ")) {
                return data.to_string();
            }
        }
    })
    .await
    .expect("SSE event timed out")
}

/// Sends one legacy SSE message, then checks its HTTP status.
async fn legacy_post(app: &Router, request: Request) {
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
}

/// Makes sure that each legacy SSE call keeps the headers of its own POST request.
#[tokio::test]
async fn returns_absolute_upload_urls_over_legacy_sse() {
    let (_root, server) = test_server();
    let app = mcp_http::router(server, authorities(), CancellationToken::new());
    let mut open = request(Method::GET, "/mcp", &Value::Null);
    open.headers_mut().remove("mcp-protocol-version");
    open.headers_mut()
        .insert(header::ACCEPT, "text/event-stream".parse().unwrap());
    let response = app.clone().oneshot(open).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let endpoint = format!("/mcp{}", next_event(&mut stream).await);
    let initialize = json!({
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    });
    legacy_post(&app, request(Method::POST, &endpoint, &initialize)).await;
    let initialized: Value = serde_json::from_str(&next_event(&mut stream).await).unwrap();
    assert!(initialized.get("error").is_none());
    let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    legacy_post(&app, request(Method::POST, &endpoint, &notification)).await;

    for (id, host) in [(1, "first.example"), (2, "second.example")] {
        let mut call = request(Method::POST, &endpoint, &prepare(id));
        call.headers_mut().insert(
            header::REFERER,
            format!("https://{host}/ghidra/mcp").parse().unwrap(),
        );
        legacy_post(&app, call).await;
        let response: Value = serde_json::from_str(&next_event(&mut stream).await).unwrap();
        check_result(&response, &format!("https://{host}/ghidra/upload"));
    }
}

/// Checks that `ghidra_upload prepare` accepts valid firmware import flags.
#[tokio::test]
async fn accepts_firmware_import_flags_in_prepare() {
    let (_root, server) = test_server();
    let arguments = json!({
        "operation": "prepare",
        "md5": "0123456789abcdef0123456789abcdef",
        "params": {
            "fileName": "firmware.srec",
            "size": 256,
            "processor": "ARM:LE:32:Cortex",
            "compilerSpec": "default",
            "loader": "MotorolaHexLoader",
            "baseAddress": "0x08000000",
            "reimport": true
        }
    })
    .as_object()
    .unwrap()
    .clone();
    let result = server.call("ghidra_upload".into(), arguments).await;
    assert_ne!(result.is_error, Some(true), "{result:?}");
}

/// Makes an upload router and state without Ghidra processes.
fn upload_router() -> (tempfile::TempDir, Arc<McpState>, Arc<UploadService>, Router) {
    let root = tempfile::tempdir().unwrap();
    let state = crate::state::test_state(root.path());
    state.paths.ensure_layout().unwrap();
    let uploads =
        UploadService::new(state.clone(), authorities(), CancellationToken::new()).unwrap();
    let app = Router::new()
        .route("/upload", axum::routing::post(upload))
        .with_state(uploads.clone());
    (root, state, uploads, app)
}

/// Prepares an upload credential for `payload` and registers a ready session for its MD5.
fn prepare_ready_upload(
    state: &McpState,
    uploads: &UploadService,
    payload: &[u8],
) -> (String, String) {
    let md5 = format!("{:x}", md5::compute(payload));
    let mut session = crate::model::SessionRecord::launching(
        md5.clone(),
        "sample.bin".to_string(),
        "bridge-token".to_string(),
    );
    session.mark_ready();
    state.put_session(&session).unwrap();
    let (_, spec) = uploads
        .prepare(
            md5.clone(),
            PrepareParams {
                file_name: "sample.bin".to_string(),
                size: NonZeroU64::new(payload.len() as u64).unwrap(),
                processor: None,
                compiler_spec: None,
                loader: None,
                base_address: None,
                reimport: false,
            },
        )
        .unwrap();
    let authorization = spec["headers"]["Authorization"]
        .as_str()
        .unwrap()
        .to_string();
    (md5, authorization)
}

/// Builds a `POST /upload` request with `authorization` and raw `payload` bytes.
fn post_upload_request(uri: &str, authorization: &str, payload: &'static [u8]) -> Request {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, authorization)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(payload))
        .unwrap()
}

/// Reads the HTTP status and JSON body from one upload response.
async fn upload_json_response(app: &Router, request: Request) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Checks that `POST /upload` refuses forbidden `Host` and `Origin` values before grant use.
#[tokio::test]
async fn post_upload_rejects_invalid_hosts_and_origins_with_json_403() {
    let (_root, state, uploads, app) = upload_router();
    let payload: &'static [u8] = b"\x7fELFupload-test";
    let (md5, auth) = prepare_ready_upload(&state, &uploads, payload);

    for bad_origin in [
        "https://127.0.0.1:18489",
        "http://127.0.0.1:6274",
        "http://localhost:6274",
        "http://127.0.0.1:18489/mcp",
        "http://127.0.0.1:18489/?a=1",
    ] {
        let mut req = post_upload_request("/upload", &auth, payload);
        req.headers_mut()
            .insert(header::ORIGIN, bad_origin.parse().unwrap());
        let (status, body) = upload_json_response(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{bad_origin}");
        assert_eq!(body, json!({ "error": "upload Origin is not allowed" }));
    }

    let mut duplicate_origin = post_upload_request("/upload", &auth, payload);
    duplicate_origin
        .headers_mut()
        .insert(header::ORIGIN, "http://127.0.0.1:18489".parse().unwrap());
    duplicate_origin
        .headers_mut()
        .append(header::ORIGIN, "http://127.0.0.1:18489".parse().unwrap());
    let (status, body) = upload_json_response(&app, duplicate_origin).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "upload Origin is not allowed" }));

    let mut duplicate_host = post_upload_request("http://127.0.0.1:18489/upload", &auth, payload);
    duplicate_host
        .headers_mut()
        .append(header::HOST, "127.0.0.1:18489".parse().unwrap());
    let (status, body) = upload_json_response(&app, duplicate_host).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "upload Host is not allowed" }));

    // Authority rejections occur before UploadGrant removal, so the grant stays valid.
    let (status, body) =
        upload_json_response(&app, post_upload_request("/upload", &auth, payload)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["session"]["md5"], md5);
}

/// Checks `Origin` parity, credential removal before `Content-Type`, and body discard.
#[tokio::test]
async fn post_upload_preserves_origin_parity_and_grant_consumption_order() {
    let (_root, state, uploads, app) = upload_router();
    let payload: &'static [u8] = b"\x7fELFparity-test";

    for origin in [
        None,
        Some("http://127.0.0.1:18489"),
        Some("http://LOCALHOST:18489"),
        Some("http://user@127.0.0.1:18489"),
    ] {
        let (_, auth) = prepare_ready_upload(&state, &uploads, payload);
        let mut req = post_upload_request("/upload", &auth, payload);
        if let Some(origin) = origin {
            req.headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        let (status, body) = upload_json_response(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{origin:?}: {body}");
    }

    let (_, auth) = prepare_ready_upload(&state, &uploads, payload);
    let mut fallback_req = post_upload_request("http://127.0.0.1:18489/upload", &auth, payload);
    fallback_req.headers_mut().remove(header::HOST);
    fallback_req.headers_mut().insert(
        header::CONTENT_TYPE,
        "Application/Octet-Stream; boundary=raw".parse().unwrap(),
    );
    let (status, _) = upload_json_response(&app, fallback_req).await;
    assert_eq!(status, StatusCode::OK);

    let (_, auth) = prepare_ready_upload(&state, &uploads, payload);
    let discarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = discarded.clone();
    let chunks = futures::stream::iter([&payload[..4], &payload[4..]]).map(move |chunk| {
        counter.fetch_add(chunk.len(), std::sync::atomic::Ordering::SeqCst);
        Ok::<_, std::io::Error>(chunk)
    });
    let wrong_media = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(chunks))
        .unwrap();
    let (status, body) = upload_json_response(&app, wrong_media).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        body,
        json!({ "error": "upload Content-Type must be application/octet-stream" })
    );
    assert_eq!(
        discarded.load(std::sync::atomic::Ordering::SeqCst),
        payload.len()
    );

    let (status, body) =
        upload_json_response(&app, post_upload_request("/upload", &auth, payload)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "upload credential has expired or was used" })
    );
}
