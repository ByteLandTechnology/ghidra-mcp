// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Shared HTTP header helpers and declarative `Host` and `Origin` policies.
//!
//! Front-end HTTP routers attach [`EndpointGuard`] through [`enforce_endpoint_policy`]
//! to reject cross-site browser requests and DNS rebinding before route handlers run.
//! Lower layers such as [`crate::bridge`] use only the pure header helpers in this
//! module.

mod middleware;

pub use middleware::{drain_stream, enforce_endpoint_policy, EndpointGuard};

use axum::http::{header, uri::Authority, HeaderMap, HeaderValue, Uri};
use std::net::IpAddr;
use tokio_util::sync::CancellationToken;

/// Rules for optional `Origin` headers on an HTTP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Accepts HTTP or HTTPS origins on loopback or a listener host, without `@`.
    LoopbackOrListener,
    /// Accepts HTTP origins whose `host:port` authority names the listener.
    ListenerHttp,
}

/// How [`enforce_endpoint_policy`] formats an endpoint policy failure.
#[derive(Clone, Debug)]
pub enum ErrorFormat {
    /// Returns a plain-text HTTP `403` response.
    PlainText,
    /// Checks cancellation first, drains refused request bodies, and returns JSON errors.
    DrainedJson(CancellationToken),
}

/// Declarative `Host`, `Origin`, and error rules for one HTTP endpoint.
#[derive(Clone, Debug)]
pub struct EndpointPolicy {
    /// The permitted `host:port` forms of the listener.
    pub authorities: [String; 2],
    /// How the guard checks an optional `Origin` header.
    pub origin: OriginPolicy,
    /// The public `403` message when `Host` or `:authority` is not permitted.
    pub host_error: &'static str,
    /// The public `403` message when `Origin` is not permitted.
    pub origin_error: &'static str,
    /// How the guard formats policy and shutdown responses.
    pub error_format: ErrorFormat,
}

/// A validated `Origin` header value that [`enforce_endpoint_policy`] stores in extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedOrigin(pub HeaderValue);

/// Returns a header that occurs one time.
pub fn single_header<K: header::AsHeaderName>(headers: &HeaderMap, name: K) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// Returns `true` when `headers` has one `Content-Type` header with `expected`.
pub fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    single_header(headers, header::CONTENT_TYPE)
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

/// Validates `Host` and `Origin` against `policy` and returns an optional [`ValidatedOrigin`].
pub(super) fn validate_request(
    uri: &Uri,
    headers: &HeaderMap,
    policy: &EndpointPolicy,
) -> Result<Option<ValidatedOrigin>, &'static str> {
    let host = if headers.contains_key(header::HOST) {
        single_header(headers, header::HOST)
    } else {
        // HTTP/2 uses :authority, and a request can have no separate Host header.
        uri.authority().map(Authority::as_str)
    };
    if !host.is_some_and(|host| authority_permitted(host, &policy.authorities)) {
        return Err(policy.host_error);
    }
    if !headers.contains_key(header::ORIGIN) {
        return Ok(None);
    }
    let origin = single_header(headers, header::ORIGIN)
        .filter(|origin| origin_permitted(origin, policy.origin, &policy.authorities))
        .ok_or(policy.origin_error)?;
    HeaderValue::from_str(origin)
        .map(|value| Some(ValidatedOrigin(value)))
        .map_err(|_| policy.origin_error)
}

/// Returns `true` when `value` matches one of the `host:port` forms of the listener.
fn authority_permitted(value: &str, authorities: &[String; 2]) -> bool {
    let Ok(authority) = value.parse::<Authority>() else {
        return false;
    };
    authorities.iter().any(|permitted| {
        let permitted: Authority = permitted
            .parse()
            .expect("bound listener authority is valid");
        authority.host().eq_ignore_ascii_case(permitted.host())
            && authority.port_u16() == permitted.port_u16()
    })
}

/// Returns `true` when `value` is a root `Origin` URI without a query that obeys `policy`.
fn origin_permitted(value: &str, policy: OriginPolicy, authorities: &[String; 2]) -> bool {
    value.parse::<Uri>().is_ok_and(|origin| {
        origin.path() == "/"
            && origin.query().is_none()
            && origin
                .scheme_str()
                .zip(origin.authority())
                .is_some_and(|(scheme, authority)| {
                    origin_authority_permitted(scheme, authority, policy, authorities)
                })
    })
}

/// Returns `true` when the `Origin` scheme and authority obey `policy`.
fn origin_authority_permitted(
    scheme: &str,
    authority: &Authority,
    policy: OriginPolicy,
    authorities: &[String; 2],
) -> bool {
    match policy {
        OriginPolicy::LoopbackOrListener => {
            (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                && !authority.as_str().contains('@')
                && (is_loopback_host(authority.host())
                    || authorities.iter().any(|permitted| {
                        let permitted: Authority = permitted
                            .parse()
                            .expect("bound listener authority is valid");
                        authority.host().eq_ignore_ascii_case(permitted.host())
                    }))
        }
        OriginPolicy::ListenerHttp => {
            scheme.eq_ignore_ascii_case("http")
                && authority_permitted(authority.as_str(), authorities)
        }
    }
}

/// Returns `true` for `localhost` or a loopback IP literal.
fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .as_ref()
            .is_ok_and(IpAddr::is_loopback)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the default listener authorities for unit tests.
    fn authorities() -> [String; 2] {
        ["127.0.0.1:18489".to_string(), "localhost:18489".to_string()]
    }

    /// Checks `single_header` and `has_media_type` for absent, valid, and repeated headers.
    #[test]
    fn extracts_single_headers_and_media_types() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_header(&headers, header::HOST), None);
        assert!(!has_media_type(&headers, "application/json"));

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=utf-8"),
        );
        assert_eq!(
            single_header(&headers, "content-type"),
            Some("Application/JSON; charset=utf-8")
        );
        assert!(has_media_type(&headers, "application/json"));
        assert!(!has_media_type(&headers, "application/octet-stream"));

        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert_eq!(single_header(&headers, header::CONTENT_TYPE), None);
        assert!(!has_media_type(&headers, "application/json"));
    }

    /// Checks `Host` fallback and the two `OriginPolicy` modes.
    #[test]
    fn enforces_host_fallback_and_origin_policies() {
        let mcp_policy = EndpointPolicy {
            authorities: authorities(),
            origin: OriginPolicy::LoopbackOrListener,
            host_error: "MCP Host is not allowed",
            origin_error: "MCP Origin is not allowed",
            error_format: ErrorFormat::PlainText,
        };
        let upload_policy = EndpointPolicy {
            authorities: authorities(),
            origin: OriginPolicy::ListenerHttp,
            host_error: "upload Host is not allowed",
            origin_error: "upload Origin is not allowed",
            error_format: ErrorFormat::DrainedJson(CancellationToken::new()),
        };

        let h2_uri: Uri = "http://localhost:18489/mcp".parse().unwrap();
        assert_eq!(
            validate_request(&h2_uri, &HeaderMap::new(), &mcp_policy),
            Ok(None)
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:18489"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://[::1]:6274"),
        );
        let uri: Uri = "/mcp".parse().unwrap();
        assert_eq!(
            validate_request(&uri, &headers, &mcp_policy),
            Ok(Some(ValidatedOrigin(HeaderValue::from_static(
                "https://[::1]:6274"
            ))))
        );
        assert_eq!(
            validate_request(&uri, &headers, &upload_policy),
            Err("upload Origin is not allowed")
        );

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://user@127.0.0.1:18489"),
        );
        assert_eq!(
            validate_request(&uri, &headers, &mcp_policy),
            Err("MCP Origin is not allowed")
        );
        assert_eq!(
            validate_request(&uri, &headers, &upload_policy),
            Ok(Some(ValidatedOrigin(HeaderValue::from_static(
                "http://user@127.0.0.1:18489"
            ))))
        );
    }
}
