// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Tests of `listing_window` in `ghidra_listing`.

use super::*;
use crate::tools::catalog;

/// Makes sure that `listing_window.get` maps to `ghidra_listing` `window.get`.
#[test]
fn listing_window_maps_to_listing_domain_operation() {
    assert_eq!(
        catalog::bridge_target("listing_window.get"),
        Some(("listing", "window.get".to_string()))
    );

    let tools = tool_definitions();
    let listing = tools
        .iter()
        .find(|tool| tool["name"] == "ghidra_listing")
        .expect("ghidra_listing tool");
    assert!(listing["description"]
        .as_str()
        .expect("listing description")
        .contains("address windows"));

    if catalog::domain("listing")
        .and_then(|domain| domain.operation("window.get"))
        .is_none()
    {
        return;
    }

    let md5 = "0123456789abcdef0123456789abcdef";
    let (window_op, window_req) = prepare(
        "ghidra_listing",
        object(json!({
            "operation": "window.get",
            "md5": md5,
            "params": {
                "filter": { "kind": "all" },
                "page": { "limit": 80 },
                "scan": { "range": { "start": "ram:00401000" }, "timeout_ms": 15000 }
            }
        })),
    )
    .expect("valid listing window call");
    match &window_op.route {
        Route::Bridge(method) => assert_eq!(method, "listing_window.get"),
        Route::Local(_) => panic!("ghidra_listing window.get must go to the bridge"),
    }
    assert!(window_op.effects.read_only);
    assert_eq!(window_req.md5.as_deref(), Some(md5));

    let extra_param = prepare(
        "ghidra_listing",
        object(json!({
            "operation": "window.get",
            "md5": md5,
            "params": { "unexpected": true }
        })),
    )
    .err()
    .expect("window.get rejects unknown parameter");
    assert!(reason(&extra_param).contains("Valid parameters: `filter`, `page`, `scan`."));

    let (_, doc) = help::run(object(json!({
        "domain": "ghidra_listing",
        "operation": "window.get"
    })))
    .expect("help entry");
    assert_eq!(doc["md5"], "required");
    assert_eq!(doc["effects"]["read_only"], true);
    assert_eq!(doc["inputSchema"]["type"], "object");
}

/// Makes sure that `control_flow_graph` and `reference_context` have no operation.
#[test]
fn removed_composite_methods_are_not_in_the_catalog() {
    let md5 = "0123456789abcdef0123456789abcdef";

    let cfg_error = prepare(
        "ghidra_function",
        object(json!({
            "operation": "control_flow_graph.get",
            "md5": md5,
            "params": {}
        })),
    )
    .err()
    .expect("control_flow_graph.get is absent");
    assert!(
        reason(&cfg_error).contains("unknown operation of ghidra_function: control_flow_graph.get")
    );

    let ref_error = prepare(
        "ghidra_reference",
        object(json!({
            "operation": "context.list",
            "md5": md5,
            "params": {}
        })),
    )
    .err()
    .expect("context.list is absent");
    assert!(reason(&ref_error).contains("unknown operation of ghidra_reference: context.list"));
}

/// Makes sure that `bridge_target` rejects `control_flow_graph.get`.
#[test]
#[should_panic(expected = "domain `control_flow_graph` is not in the domain table")]
fn bridge_target_rejects_control_flow_graph() {
    let _ = catalog::bridge_target("control_flow_graph.get");
}

/// Makes sure that `bridge_target` rejects `reference_context.list`.
#[test]
#[should_panic(expected = "domain `reference_context` is not in the domain table")]
fn bridge_target_rejects_reference_context() {
    let _ = catalog::bridge_target("reference_context.list");
}
