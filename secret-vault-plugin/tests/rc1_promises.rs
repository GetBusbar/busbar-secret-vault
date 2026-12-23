// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end KV v2 secret resolution tests against an in-process fake Vault via wire transcripts.

mod golden;

use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::need::op;

const SETTINGS: &[u8] = br#"{"addr":"https://vault.example:8200","token":{"$secret":1}}"#;

const KV_V2_READ: &[u8] = br#"{"request_id":"r1","lease_id":"","renewable":false,"lease_duration":600,"data":{"data":{"password":"hunter2","username":"svc-busbar"},"metadata":{"version":3,"destroyed":false}}}"#;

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

/// The native-endian `u32` at `at`.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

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
    let fetch = &needs[1];
    assert!(
        has(fetch, b"GEThttps://vault.example:8200/v1/kv/data/app"),
        "a GET of the entry"
    );
    assert!(has(fetch, b"X-Vault-Token"));
    assert!(has(fetch, b"s.token"));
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

#[test]
fn promise_vault_reads_through_the_configured_ca() {
    let settings = br#"{"addr":"https://vault.example:8200","token":{"$secret":1},"ca_cert_pem":{"$trust":3}}"#;
    let mut answers = vec![
        golden::need_res(op::SECRET, 0, 0, b"s.token", &[]),
        golden::need_res(op::FETCH, 0, 200, KV_V2_READ, &[]),
    ]
    .into_iter();
    let mut needs = Vec::new();
    let refs: [&[u8]; 1] = [br#"{"path":"kv/data/app#password"}"#];
    let transcript = golden::secret(&busbar_secret_vault::PLUGIN, settings, &refs, |need| {
        needs.push(need.to_vec());
        answers.next().unwrap_or_default()
    });
    assert_eq!(crossing(&transcript, "resolve.0.2").0, 0);
    // The NEED record: an 8-byte head, then `NeedRec`, whose `op` is at 0 and `trust` at 28.
    let fetch = &needs[1];
    assert_eq!(word(fetch, 8), op::FETCH);
    assert_eq!(word(fetch, 8 + 28), 3, "the FETCH names the CA's handle");
}

#[test]
fn promise_vault_is_never_sent_a_token_that_cannot_be_a_header() {
    for token in [&b""[..], b"s.tok\r\n", b"s.tok\r\nX-Other: 1"] {
        let mut needs = Vec::new();
        let refs: [&[u8]; 1] = [br#"{"path":"kv/data/app#password"}"#];
        let transcript = golden::secret(&busbar_secret_vault::PLUGIN, SETTINGS, &refs, |need| {
            needs.push(need.to_vec());
            golden::need_res(op::SECRET, 0, 0, token, &[])
        });
        assert_eq!(needs.len(), 1, "only the token is asked for, never a FETCH");
        assert_eq!(word(&needs[0], 8), op::SECRET);
        let (status, answer) = crossing(&transcript, "resolve.0.1");
        assert_eq!(status, 1, "the resolve is refused");
        // The refusal record: an 8-byte head, the status, then the code.
        assert_eq!(word(&answer, 12), R_CONFIG);
        assert!(
            !has(&answer, b"s.tok"),
            "the refusal never quotes the token"
        );
    }
}
