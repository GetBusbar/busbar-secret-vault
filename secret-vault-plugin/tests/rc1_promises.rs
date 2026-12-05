// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Release-candidate promise tests (rc1 suite): the plugin resolves a config secret reference from a
//! HashiCorp Vault KV v2 mount. The plugin opens no socket: it asks the host for a SECRET (the
//! token) and a FETCH (the read) and judges the reply. Vault is therefore an in-process fake that
//! answers the FETCH with a real KV v2 read body (`{"data":{"data":{..},"metadata":{..}}}`), driven
//! through the linked image's real entries by the wire-golden recorder.

mod golden;

use busbar_plugin_sdk::need::op;

const SETTINGS: &[u8] = br#"{"addr":"https://vault.example:8200","token":{"$secret":1}}"#;

/// What `GET /v1/kv/data/app` answers on a KV v2 mount: two fields and the version metadata.
const KV_V2_READ: &[u8] = br#"{"request_id":"r1","lease_id":"","renewable":false,"lease_duration":600,"data":{"data":{"password":"hunter2","username":"svc-busbar"},"metadata":{"version":3,"destroyed":false}}}"#;

/// One resolve's outcome out of the recorder's transcript: the status and answer bytes of `label`.
fn crossing(transcript: &str, label: &str) -> (u32, Vec<u8>) {
    let prefix = format!("{label} ");
    let line = transcript
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("the transcript has no `{label}` crossing"));
    let mut words = line.split(' ').skip(1);
    let status = words
        .next()
        .and_then(|s| s.parse().ok())
        .expect("the crossing's status");
    let hex = words.next().unwrap_or("");
    let bytes = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    (status, bytes)
}

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Resolve each reference against the fake Vault. Returns the transcript and the NEEDs the plugin
/// asked the host (the token SECRET then the FETCH, per reference).
fn resolve_against_fake_vault(refs: &[&[u8]]) -> (String, Vec<Vec<u8>>) {
    let mut answers = Vec::new();
    for _ in refs {
        answers.push(golden::need_res(op::SECRET, 0, 0, b"s.token", &[]));
        answers.push(golden::need_res(
            op::FETCH,
            0,
            200,
            KV_V2_READ,
            &[("content-type", b"application/json")],
        ));
    }
    let mut answers = answers.into_iter();
    let mut needs = Vec::new();
    let transcript = golden::secret(&busbar_secret_vault::PLUGIN, SETTINGS, refs, |need| {
        needs.push(need.to_vec());
        answers.next().unwrap_or_default()
    });
    (transcript, needs)
}

#[test]
fn promise_vault_resolves_a_kv_v2_secret_field_by_hash_suffix() {
    let (transcript, needs) = resolve_against_fake_vault(&[br#"{"path":"kv/data/app#password"}"#]);
    // The plugin asked Vault's KV v2 read API for the entry, authenticating with the token.
    let fetch = &needs[1];
    assert!(
        has(fetch, b"GEThttps://vault.example:8200/v1/kv/data/app"),
        "a GET of the entry"
    );
    assert!(has(fetch, b"X-Vault-Token"));
    assert!(has(fetch, b"s.token"));
    // It resolved the named field's value, and nothing else from the read.
    let (status, value) = crossing(&transcript, "resolve.0.2");
    assert_eq!(status, 0, "the resolve succeeds");
    assert!(has(&value, b"hunter2"));
    assert!(!has(&value, b"svc-busbar"), "no other field of the entry");
    assert!(!has(&value, b"destroyed"), "none of the KV v2 metadata");
}

#[test]
fn promise_vault_resolves_a_kv_v2_secret_field_by_field_key() {
    let (transcript, needs) =
        resolve_against_fake_vault(&[br#"{"path":"kv/data/app","field":"username"}"#]);
    assert!(has(&needs[1], b"https://vault.example:8200/v1/kv/data/app"));
    let (status, value) = crossing(&transcript, "resolve.0.2");
    assert_eq!(status, 0, "the resolve succeeds");
    assert!(has(&value, b"svc-busbar"));
    assert!(!has(&value, b"hunter2"), "no other field of the entry");
}

#[test]
fn promise_vault_states_the_lease_vault_gave_for_the_read() {
    let (transcript, _) = resolve_against_fake_vault(&[br#"{"path":"kv/data/app#password"}"#]);
    let (status, answer) = crossing(&transcript, "resolve.0.2");
    assert_eq!(status, 0);
    assert!(
        has(&answer, &600u64.to_ne_bytes()),
        "the 600 second lease Vault stated rides the answer"
    );
}
