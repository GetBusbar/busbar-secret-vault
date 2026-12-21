// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Byte-for-byte wire transcript regression tests against `wire_golden.txt`.

mod golden;

use busbar_plugin_sdk::need::{need_status, op};

const SETTINGS: &[u8] = br#"{"addr":"https://vault.example:8200","token":{"$secret":1}}"#;
// Legacy config with literal token and timeout_secs to exercise migration on open.
const LEGACY: &[u8] =
    br#"{"addr":"https://vault.example:8200","token":"s.literal","timeout_secs":5}"#;

const KV: &[u8] =
    br#"{"data":{"data":{"password":"hunter2"},"metadata":{"version":3}},"lease_duration":600}"#;

fn token() -> Vec<u8> {
    golden::need_res(op::SECRET, 0, 0, b"s.token", &[])
}

fn fetched(status: u64, body: &[u8], headers: &[(&str, &[u8])]) -> Vec<u8> {
    golden::need_res(op::FETCH, 0, status, body, headers)
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let refs: [&[u8]; 6] = [
        br#"{"path":"kv/data/app#password"}"#,
        br#"{"path":"kv/data/app","field":"missing"}"#,
        br#"{"path":"kv/data/gone#x"}"#,
        br#"{"path":"kv/data/busy#x"}"#,
        br#"{"path":"kv/data/app#password"}"#,
        b"{}",
    ];
    // In order: each resolve's NEED steps (the token, then the FETCH); the fifth's token is refused.
    let mut answers = vec![
        token(),
        fetched(200, KV, &[("content-type", b"application/json")]),
        token(),
        fetched(200, KV, &[]),
        token(),
        fetched(404, br#"{"errors":[]}"#, &[]),
        token(),
        fetched(429, b"", &[("Retry-After", b" 7 ")]),
        golden::need_res(op::SECRET, need_status::DENIED, 0, b"", &[]),
    ]
    .into_iter();
    let plugin = &busbar_secret_vault::PLUGIN;
    let mut wire = golden::secret(plugin, SETTINGS, &refs, |_| {
        answers.next().unwrap_or_default()
    });
    let mut legacy = vec![fetched(200, KV, &[])].into_iter();
    wire += &golden::secret(plugin, LEGACY, &[refs[0]], |_| {
        legacy.next().unwrap_or_default()
    });
    wire += &golden::secret(plugin, b"{}", &[], |_| Vec::new());
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
