// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Axum middleware that enforces [`EndpointPolicy`] on HTTP routers.

use super::{validate_request, EndpointPolicy, ErrorFormat};
use axum::{
    body::BodyDataStream,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use futures::StreamExt;
use serde_json::json;
use std::{sync::Arc, time::Duration};

/// The maximum number of bytes that the daemon reads and discards after it refuses a request.
const DRAIN_LIMIT: u64 = 1024 * 1024 * 1024;

/// The maximum time that the daemon reads and discards bytes after it refuses a request.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared Axum middleware state that enforces one [`EndpointPolicy`].
#[derive(Clone, Debug)]
pub struct EndpointGuard {
    /// The policy that this guard enforces on each request.
    policy: Arc<EndpointPolicy>,
}

impl EndpointGuard {
    /// Creates an endpoint guard for `policy`.
    pub fn new(policy: EndpointPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

/// Enforces `Host` and `Origin` rules before an HTTP route handler runs.
pub async fn enforce_endpoint_policy(
    State(guard): State<EndpointGuard>,
    mut request: Request,
    next: Next,
) -> Response {
    if let ErrorFormat::DrainedJson(cancellation) = &guard.policy.error_format {
        if cancellation.is_cancelled() {
            return json_error(StatusCode::SERVICE_UNAVAILABLE, "daemon is shutting down");
        }
    }
    match validate_request(request.uri(), request.headers(), &guard.policy) {
        Ok(origin) => {
            if let Some(origin) = origin {
                request.extensions_mut().insert(origin);
            }
            next.run(request).await
        }
        Err(message) => match &guard.policy.error_format {
            ErrorFormat::PlainText => (StatusCode::FORBIDDEN, message).into_response(),
            ErrorFormat::DrainedJson(cancellation) => {
                let mut stream = request.into_body().into_data_stream();
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => {}
                    () = drain_stream(&mut stream) => {}
                }
                json_error(StatusCode::FORBIDDEN, message)
            }
        },
    }
}

/// Reads and discards the other bytes of a refused HTTP body stream.
///
/// Many clients send all of the body before they read the response. Some bytes
/// can arrive after the daemon closes the connection. Then the operating system
/// resets the connection, and the client does not get the error response. The
/// limits stop a client that sends too much data.
pub async fn drain_stream(stream: &mut BodyDataStream) {
    let discard = async {
        let mut read = 0u64;
        while let Some(Ok(chunk)) = stream.next().await {
            read = read.saturating_add(chunk.len() as u64);
            if read > DRAIN_LIMIT {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, discard).await;
}

/// Formats a JSON error response with `status` and `message`.
fn json_error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}
