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

/// Makes an isolated upload service, its router, and its cancellation token.
fn test_upload_router() -> (
    tempfile::TempDir,
    Arc<UploadService>,
    Router,
    CancellationToken,
) {
    let root = tempfile::tempdir().unwrap();
    let state = crate::state::test_state(root.path());
    fs::create_dir_all(&state.paths.tmp_dir).unwrap();
    let cancellation = CancellationToken::new();
    let uploads = UploadService::new(state, authorities(), cancellation.child_token()).unwrap();
    let app = router(uploads.clone());
    (root, uploads, app, cancellation)
}

/// Prepares one four-byte upload credential and returns its `Authorization` header value.
fn prepare_auth_header(uploads: &UploadService) -> String {
    let params: PrepareParams =
        serde_json::from_value(json!({ "fileName": "sample.bin", "size": 4 })).unwrap();
    let (_, value) = uploads
        .prepare("098f6bcd4621d373cade4e832627b4f6".to_string(), params)
        .unwrap();
    value["headers"]["Authorization"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Reads the JSON body of an upload HTTP response.
async fn response_json(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Checks `Host`, `:authority`, `Origin`, duplicate headers, and shutdown order on `POST /upload`.
#[tokio::test]
async fn post_upload_enforces_host_origin_duplicates_and_cancellation() {
    let (_root, uploads, app, cancellation) = test_upload_router();
    let auth = prepare_auth_header(&uploads);

    for bad_host in ["evil.rebind.example", "evil.rebind.example:18489"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header(header::HOST, bad_host)
            .header(header::AUTHORIZATION, &auth)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from("test"))
            .unwrap();
        let (status, body) = response_json(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, json!({ "error": "upload Host is not allowed" }));
    }

    let mut dup_host = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth)
        .body(Body::empty())
        .unwrap();
    dup_host
        .headers_mut()
        .append(header::HOST, "localhost:18489".parse().unwrap());
    let (status, body) = response_json(app.clone().oneshot(dup_host).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "upload Host is not allowed" }));

    for bad_origin in [
        "https://127.0.0.1:18489",
        "http://localhost:6274",
        "http://evil.example:18489",
        "http://127.0.0.1:18489/upload",
        "http://127.0.0.1:18489?x=1",
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header(header::HOST, "127.0.0.1:18489")
            .header(header::ORIGIN, bad_origin)
            .header(header::AUTHORIZATION, &auth)
            .body(Body::empty())
            .unwrap();
        let (status, body) = response_json(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{bad_origin}");
        assert_eq!(body, json!({ "error": "upload Origin is not allowed" }));
    }

    let mut dup_origin = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::ORIGIN, "http://127.0.0.1:18489")
        .body(Body::empty())
        .unwrap();
    dup_origin
        .headers_mut()
        .append(header::ORIGIN, "http://localhost:18489".parse().unwrap());
    let (status, body) = response_json(app.clone().oneshot(dup_origin).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "upload Origin is not allowed" }));

    // Authority-only HTTP/2 request and `authority_allowed` userinfo parity pass the guard.
    let permitted = Request::builder()
        .method(Method::POST)
        .uri("http://localhost:18489/upload")
        .header(header::ORIGIN, "http://user@127.0.0.1:18489")
        .body(Body::empty())
        .unwrap();
    let (status, body) = response_json(app.clone().oneshot(permitted).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "a valid upload credential is required" })
    );

    // Guard rejections above did not consume `auth`.
    let consume_check = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::empty())
        .unwrap();
    let (status, _) = response_json(app.clone().oneshot(consume_check).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    cancellation.cancel();
    let cancelled = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "evil.rebind.example")
        .body(Body::from("test"))
        .unwrap();
    let (status, body) = response_json(app.oneshot(cancelled).await.unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "error": "daemon is shutting down" }));
}

/// Checks `Content-Type` rules and single-use `UploadGrant` consumption on `415`.
#[tokio::test]
async fn post_upload_consumes_grant_on_invalid_content_type() {
    let (_root, uploads, app, _cancellation) = test_upload_router();
    let auth = prepare_auth_header(&uploads);

    // Duplicate Authorization headers fail before grant removal.
    let mut dup_auth = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::empty())
        .unwrap();
    dup_auth
        .headers_mut()
        .append(header::AUTHORIZATION, auth.parse().unwrap());
    let (status, body) = response_json(app.clone().oneshot(dup_auth).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "a valid upload credential is required" })
    );

    // Wrong Content-Type returns 415 after `authorize` removes the single-use grant.
    let wrong_type = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::ORIGIN, "http://localhost:18489")
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("test"))
        .unwrap();
    let (status, body) = response_json(app.clone().oneshot(wrong_type).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        body,
        json!({ "error": "upload Content-Type must be application/octet-stream" })
    );

    let reuse = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from("test"))
        .unwrap();
    let (status, body) = response_json(app.clone().oneshot(reuse).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "upload credential has expired or was used" })
    );

    // Duplicate Content-Type headers also return 415.
    let auth2 = prepare_auth_header(&uploads);
    let mut dup_type = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth2)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::empty())
        .unwrap();
    dup_type.headers_mut().append(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    let (status, _) = response_json(app.clone().oneshot(dup_type).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Case-insensitive media type with parameters passes `has_media_type`.
    let auth3 = prepare_auth_header(&uploads);
    let parameterized = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .header(header::AUTHORIZATION, &auth3)
        .header(header::CONTENT_TYPE, "Application/Octet-Stream; version=1")
        .header(header::CONTENT_LENGTH, "8")
        .body(Body::empty())
        .unwrap();
    let (status, body) = response_json(app.oneshot(parameterized).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({ "error": "upload Content-Length does not match the prepared size" })
    );
}

/// Checks that refused `POST /upload` requests drain unread body chunks unless cancelled.
#[tokio::test]
async fn post_upload_drains_refused_request_bodies() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_root, _uploads, app, cancellation) = test_upload_router();
    let make_body = || {
        let counter = Arc::new(AtomicUsize::new(0));
        let tracked = counter.clone();
        let stream = futures::stream::unfold(0usize, move |step| {
            let tracked = tracked.clone();
            async move {
                (step < 3).then(|| {
                    tracked.fetch_add(1, Ordering::SeqCst);
                    (
                        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"part")),
                        step + 1,
                    )
                })
            }
        });
        (counter, Body::from_stream(stream))
    };

    let (guard_chunks, body) = make_body();
    let bad_host = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "evil.rebind.example")
        .body(body)
        .unwrap();
    let (status, _) = response_json(app.clone().oneshot(bad_host).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(guard_chunks.load(Ordering::SeqCst), 3);

    let (handler_chunks, body) = make_body();
    let unauthorized = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "127.0.0.1:18489")
        .body(body)
        .unwrap();
    let (status, _) = response_json(app.clone().oneshot(unauthorized).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(handler_chunks.load(Ordering::SeqCst), 3);

    cancellation.cancel();
    let (cancelled_chunks, body) = make_body();
    let cancelled = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(header::HOST, "evil.rebind.example")
        .body(body)
        .unwrap();
    let (status, _) = response_json(app.oneshot(cancelled).await.unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cancelled_chunks.load(Ordering::SeqCst), 0);
}
