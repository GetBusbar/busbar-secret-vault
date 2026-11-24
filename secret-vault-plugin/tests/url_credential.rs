// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-URL-CREDENTIAL (pm/triage/PLUGIN-URL-CREDENTIAL.md): an `addr` whose literal `@` follows a `/`, `?` or
//! `#` is ambiguous: `https://tok/en@vault.example:8200` reads as host `tok` with path `/en@vault.example:8200`.
//! Today `reference::base` (secret-vault/src/reference.rs:93-95, `without_userinfo` :149-162) only looks for an
//! `@` before the first `/`, finds none, keeps the text, `is_a_server_url` accepts it, `check` declares
//! `https://tok/...` and every resolve sends `X-Vault-Token` to host `tok`. Core does not stop it: the endpoint
//! is the one `check` declared, and the operator-infrastructure class admits any resolvable, non-metadata host
//! (see the triage file). These tests assert the fail-closed rule hook-webrequest and export-webhook apply:
//! `check` and `open` refuse with R_CONFIG, the words name `addr` and echo nothing of it, and no FETCH leaves.
//!
//! EXPECTED RED at the pinned revision until the shared rule lands.

use std::time::Duration;

use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_test::suites::harness::{status_code, Harness, OpenError};
use busbar_plugin_test::{call_cx, FakeNeeds};
use busbar_secret_vault_plugin::PLUGIN;

const TOKEN: &str = r#"{"module":"fixture-source","settings":{"name":"vault-token"}}"#;
const KV2: &[u8] = br#"{"data":{"data":{"api_key":"sk-live"},"metadata":{"version":1}}}"#;

/// Ambiguous addrs: what the operator meant as a userinfo would be read as the host.
const AMBIGUOUS: [&str; 4] = [
    "https://canary/en@vault.example:8200",
    "https://canary:pa/ss@vault.example:8200",
    "https://canary?x@vault.example:8200",
    "https://canary#x@vault.example:8200",
];

fn operator(addr: &str) -> Vec<u8> {
    format!(r#"{{"addr":"{addr}","token":{TOKEN}}}"#).into_bytes()
}

fn refused_without_the_addr(answer: Result<(), OpenError>, addr: &str, at: &str) {
    let Err(error) = answer else {
        panic!("{at} accepted the ambiguous addr {addr}");
    };
    assert_eq!(
        status_code(&error),
        Some(R_CONFIG),
        "{at}, {addr}: {error:?}"
    );
    let OpenError::Config { text, .. } = &error else {
        panic!("{at}, {addr}: not a settings refusal: {error:?}");
    };
    assert!(text.contains("`addr`"), "{at}, {addr}: {text}");
    assert!(!text.contains("canary"), "{at}, {addr}: {text}");
    assert!(!text.contains("vault.example"), "{at}, {addr}: {text}");
}

#[test]
fn an_ambiguous_addr_is_refused_at_check_and_open() {
    for addr in AMBIGUOUS {
        let mut needs = FakeNeeds::new();
        needs.secret("/token", b"s.live-token");
        let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
        refused_without_the_addr(h.check("vault", &operator(addr)), addr, "check");
        refused_without_the_addr(
            h.open_secret("vault", &operator(addr)).map(|_| ()),
            addr,
            "open",
        );
        assert!(h.seen().is_empty(), "{addr}: {:?}", h.seen());
    }
}

/// The leak itself, end to end: if the ambiguous addr opens, a resolve must still never FETCH host `canary`
/// (the token rides every FETCH as `X-Vault-Token`). Today it does; the failure message names the URL it went to.
#[test]
fn the_vault_token_never_goes_to_the_host_an_ambiguous_addr_reads_as() {
    let addr = "https://canary/en@vault.example:8200";
    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"s.live-token").fetch(
        "GET",
        "https://canary/en@vault.example:8200/v1/kv/data/openai",
        200,
        &[],
        KV2,
    );
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    if let Ok(port) = h.open_secret("vault", &operator(addr)) {
        let _ = h.block_on(port.resolve(
            call_cx(Duration::from_secs(10)),
            br##"{"path":"kv/data/openai#api_key"}"##,
        ));
    }
    let to_canary: Vec<_> = h
        .seen()
        .into_iter()
        .filter(|s| s.op == "fetch" && s.dest.starts_with("https://canary/"))
        .map(|s| s.dest)
        .collect();
    assert!(
        to_canary.is_empty(),
        "the Vault token was sent to host `canary`: {to_canary:?}"
    );
}

/// The control: a percent-encoded `/` in a userinfo is not ambiguous, but R3 refuses any userinfo in `addr`
/// (the Vault token is the credential), at check and at open, echoing nothing of it.
#[test]
fn an_unambiguous_addr_with_userinfo_is_refused() {
    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"s.live-token");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let addr = "https://canary%2Fen@vault.example:8200";
    let bad = operator(addr);
    refused_without_the_addr(h.check("vault", &bad), addr, "check");
    refused_without_the_addr(h.open_secret("vault", &bad).map(|_| ()), addr, "open");
    assert!(h.seen().is_empty(), "{:?}", h.seen());
}
