// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Pure HTTP header, media-type, `Host`, and `Origin` validators.
//!
//! The HTTP and WebSocket front ends call these stateless functions to enforce
//! single-value headers, media types, listener `Host` rules, and `Origin` policies.

use axum::http::{header, uri::Authority, HeaderMap, HeaderValue, Uri};
use std::net::IpAddr;

/// Policy for HTTP `Origin` header validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Permits `http` or `https` origins on loopback or a listener host, without user credentials.
    LoopbackOrListener,
    /// Permits `http` origins with an authority that [`authority_allowed`] accepts.
    ListenerHttp,
}

/// Error returned when an HTTP `Origin` header breaks the endpoint policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginError;

/// Returns a valid ASCII header value when `name` occurs one time.
pub fn single_header<K>(headers: &HeaderMap, name: K) -> Option<&str>
where
    K: header::AsHeaderName,
{
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// Returns `true` when `Content-Type` matches `expected` before any `;` parameter.
pub fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    single_header(headers, header::CONTENT_TYPE)
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

/// Returns `true` if `value` matches one of the `host:port` listener authorities.
pub fn authority_allowed(value: &str, authorities: &[String]) -> bool {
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

/// Returns `true` when `Host` or the fallback `:authority` matches a listener authority.
pub fn listener_host_permitted(uri: &Uri, headers: &HeaderMap, authorities: &[String]) -> bool {
    let host = if headers.contains_key(header::HOST) {
        single_header(headers, header::HOST)
    } else {
        // HTTP/2 uses :authority, and a request can have no separate Host header.
        uri.authority().map(Authority::as_str)
    };
    host.is_some_and(|host| authority_allowed(host, authorities))
}

/// Validates the `Origin` header for `policy` and returns it when present.
///
/// # Errors
///
/// Fails if `Origin` occurs more than one time, is not valid ASCII, is not a root
/// URI without a query, or does not obey `policy`.
pub fn validate_origin(
    headers: &HeaderMap,
    authorities: &[String],
    policy: OriginPolicy,
) -> Result<Option<HeaderValue>, OriginError> {
    if !headers.contains_key(header::ORIGIN) {
        return Ok(None);
    }
    let origin = single_header(headers, header::ORIGIN)
        .filter(|origin| origin_permitted(origin, authorities, policy))
        .ok_or(OriginError)?;
    HeaderValue::from_str(origin)
        .map(Some)
        .map_err(|_| OriginError)
}

/// Returns `true` when an `Origin` value obeys `policy`.
fn origin_permitted(value: &str, authorities: &[String], policy: OriginPolicy) -> bool {
    value.parse::<Uri>().is_ok_and(|origin| {
        origin.path() == "/"
            && origin.query().is_none()
            && match policy {
                OriginPolicy::LoopbackOrListener => {
                    origin.scheme_str().is_some_and(|scheme| {
                        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
                    }) && origin
                        .authority()
                        .is_some_and(|authority| origin_authority_permitted(authority, authorities))
                }
                OriginPolicy::ListenerHttp => {
                    origin
                        .scheme_str()
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http"))
                        && origin.authority().is_some_and(|authority| {
                            authority_allowed(authority.as_str(), authorities)
                        })
                }
            }
    })
}

/// Returns `true` if an `Origin` authority names loopback or a listener host.
fn origin_authority_permitted(authority: &Authority, authorities: &[String]) -> bool {
    !authority.as_str().contains('@')
        && (is_loopback_host(authority.host())
            || authorities.iter().any(|permitted| {
                let permitted: Authority = permitted
                    .parse()
                    .expect("bound listener authority is valid");
                authority.host().eq_ignore_ascii_case(permitted.host())
            }))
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

    /// Returns the default listener authority pair for unit tests.
    fn listener_authorities() -> [String; 2] {
        ["127.0.0.1:18489".to_string(), "localhost:18489".to_string()]
    }

    /// Checks single-value extraction, repeated headers, and non-ASCII bytes.
    #[test]
    fn extracts_single_ascii_headers() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_header(&headers, header::HOST), None);
        assert_eq!(single_header(&headers, "host"), None);

        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:18489"));
        assert_eq!(
            single_header(&headers, header::HOST),
            Some("127.0.0.1:18489")
        );
        assert_eq!(single_header(&headers, "host"), Some("127.0.0.1:18489"));

        headers.append(header::HOST, HeaderValue::from_static("localhost:18489"));
        assert_eq!(single_header(&headers, header::HOST), None);

        let mut non_ascii = HeaderMap::new();
        non_ascii.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(b"http://localhost\xff").unwrap(),
        );
        assert_eq!(single_header(&non_ascii, header::ORIGIN), None);
    }

    /// Checks case-insensitive media-type comparisons and `;` parameters.
    #[test]
    fn matches_trimmed_media_types() {
        let mut headers = HeaderMap::new();
        assert!(!has_media_type(&headers, "application/json"));

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(" Application/JSON ; charset=utf-8 "),
        );
        assert!(has_media_type(&headers, "application/json"));
        assert!(!has_media_type(&headers, "application/octet-stream"));

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json-evil"),
        );
        assert!(!has_media_type(&headers, "application/json"));

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream; boundary=raw"),
        );
        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert!(!has_media_type(&headers, "application/octet-stream"));
    }

    /// Checks `Host` priority over `:authority` and listener port rules.
    #[test]
    fn validates_listener_host_and_authority_fallback() {
        let authorities = listener_authorities();
        assert!(authority_allowed("127.0.0.1:18489", &authorities));
        assert!(authority_allowed("LOCALHOST:18489", &authorities));
        assert!(!authority_allowed("localhost:6274", &authorities));
        assert!(!authority_allowed("localhost", &authorities));
        assert!(!authority_allowed("not a valid authority", &authorities));

        let ipv6_authorities = ["[::1]:18489".to_string(), "localhost:18489".to_string()];
        assert!(authority_allowed("[::1]:18489", &ipv6_authorities));

        let relative_uri: Uri = "/upload".parse().unwrap();
        let authority_uri: Uri = "http://127.0.0.1:18489/upload".parse().unwrap();
        let empty = HeaderMap::new();
        assert!(!listener_host_permitted(
            &relative_uri,
            &empty,
            &authorities
        ));
        assert!(listener_host_permitted(
            &authority_uri,
            &empty,
            &authorities
        ));

        let mut evil_host = HeaderMap::new();
        evil_host.insert(header::HOST, HeaderValue::from_static("evil.example:18489"));
        assert!(!listener_host_permitted(
            &authority_uri,
            &evil_host,
            &authorities
        ));

        let mut duplicate_host = HeaderMap::new();
        duplicate_host.insert(header::HOST, HeaderValue::from_static("127.0.0.1:18489"));
        duplicate_host.append(header::HOST, HeaderValue::from_static("127.0.0.1:18489"));
        assert!(!listener_host_permitted(
            &authority_uri,
            &duplicate_host,
            &authorities
        ));
    }

    /// Checks `LoopbackOrListener` and `ListenerHttp` `Origin` policies.
    #[test]
    fn validates_origin_policies() {
        let authorities = listener_authorities();
        let empty = HeaderMap::new();
        assert_eq!(
            validate_origin(&empty, &authorities, OriginPolicy::LoopbackOrListener),
            Ok(None)
        );
        assert_eq!(
            validate_origin(&empty, &authorities, OriginPolicy::ListenerHttp),
            Ok(None)
        );

        for permitted in [
            "http://localhost:6274",
            "https://127.0.0.1:9999",
            "http://[::1]:3000",
            "https://LOCALHOST:18489",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, HeaderValue::from_static(permitted));
            assert_eq!(
                validate_origin(&headers, &authorities, OriginPolicy::LoopbackOrListener),
                Ok(Some(HeaderValue::from_static(permitted))),
                "{permitted}"
            );
        }

        for rejected in [
            "null",
            "not a URI",
            "/mcp",
            "ws://127.0.0.1:18489",
            "http://user@127.0.0.1:18489",
            "http://user@localhost:6274",
            "http://127.0.0.1:18489/mcp",
            "http://127.0.0.1:18489/?a=1",
            "https://evil.example",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, HeaderValue::from_static(rejected));
            assert_eq!(
                validate_origin(&headers, &authorities, OriginPolicy::LoopbackOrListener),
                Err(OriginError),
                "{rejected}"
            );
        }

        for permitted in [
            "http://127.0.0.1:18489",
            "http://LOCALHOST:18489",
            "http://user@127.0.0.1:18489",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, HeaderValue::from_static(permitted));
            assert_eq!(
                validate_origin(&headers, &authorities, OriginPolicy::ListenerHttp),
                Ok(Some(HeaderValue::from_static(permitted))),
                "{permitted}"
            );
        }

        for rejected in [
            "https://127.0.0.1:18489",
            "http://127.0.0.1:6274",
            "http://localhost",
            "http://127.0.0.1:18489/upload",
            "http://127.0.0.1:18489/?x=1",
            "http://evil.example:18489",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, HeaderValue::from_static(rejected));
            assert_eq!(
                validate_origin(&headers, &authorities, OriginPolicy::ListenerHttp),
                Err(OriginError),
                "{rejected}"
            );
        }

        let mut duplicate = HeaderMap::new();
        duplicate.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:18489"),
        );
        duplicate.append(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:18489"),
        );
        assert_eq!(
            validate_origin(&duplicate, &authorities, OriginPolicy::ListenerHttp),
            Err(OriginError)
        );
    }
}
