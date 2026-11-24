// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Vault plugin through `busbar-plugin-test` (IF §14), the way core drives it: the secret suite (describe,
//! open, `check`'s endpoint against the Needs the fixture makes, a resolve of every known reference), and the
//! `migrate` suite for the 1.5.5 bag (C-LIMITS' vault timeout fixture, C-LIFT's plugin arm), through the real
//! entries and the suites' in-memory binder. Everything here is safe code.

use busbar_plugin_abi::fail::failed::F_BUSY;
use busbar_plugin_abi::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_secret_vault_plugin::PLUGIN;

/// The operator's config: the token is a reference to a secret source, which the suite binds at `/token`.
const TOKEN: &str = r#"{"module":"fixture-source","settings":{"name":"vault-token"}}"#;
const URL: &str = "https://vault.example:8200/v1/kv/data/openai";
const KV2: &[u8] =
    br#"{"data":{"data":{"api_key":"sk-live","other":"x"},"metadata":{"version":1}}}"#;
/// A reference well-formed for this plugin that names no secret: the suite requires REFUSED R_NOT_FOUND, which
/// Vault's 404 for its path gives.
const ABSENT: &[u8] = br##"{"path":"kv/data/busbar-suite-no-such-secret-7f3a#api_key"}"##;
const ABSENT_URL: &str = "https://vault.example:8200/v1/kv/data/busbar-suite-no-such-secret-7f3a";

fn operator(extra: &str) -> Vec<u8> {
    format!(r#"{{"addr":"https://vault.example:8200","token":{TOKEN}{extra}}}"#).into_bytes()
}

fn needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs
        .secret("/token", b"s.live-token")
        .fetch("GET", URL, 200, &[], KV2);
    needs
}

/// The secret suite's Needs: every resolve is one FETCH and each scripted answer is used once, so the known
/// path is scripted for every resolve the suite makes (two instances, repeated and concurrent), and the absent
/// path answers 404.
fn suite_needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"s.live-token");
    for _ in 0..16 {
        needs.fetch("GET", URL, 200, &[], KV2);
    }
    needs.fetch("GET", ABSENT_URL, 404, &[], b"{\"errors\":[]}");
    needs
}

#[test]
fn the_secret_suite_resolves_a_reference_through_fetch() {
    suites::secret(
        &PLUGIN,
        &operator(""),
        suite_needs(),
        &[(br##"{"path":"kv/data/openai#api_key"}"##, b"sk-live")],
        &[ABSENT],
    );
}

#[test]
fn the_secret_suite_resolves_the_two_key_form() {
    suites::secret(
        &PLUGIN,
        &operator(""),
        suite_needs(),
        &[(
            br#"{"path":"kv/data/openai","field":"api_key"}"#,
            b"sk-live",
        )],
        &[ABSENT],
    );
}

#[test]
fn a_1_5_5_timeout_moves_to_limits_and_leaves_the_bag() {
    // C-LIMITS, vault: `timeout_secs: 10` becomes this instance's `limits.timeout_ms`.
    suites::migrate(
        &PLUGIN,
        &operator(r#","timeout_secs":10"#),
        needs(),
        MigrateExpect::Settled {
            config: Some(&operator("")),
            core_cfg: &[(core_cfg::LIMITS, "", br#"{"timeout_ms":10000}"#)],
        },
    );
}

#[test]
fn a_1_5_5_literal_token_answers_lift_and_stays_at_its_slot() {
    // C-LIFT, plugin arm: the literal stays at `/token` of the CONFIG answer and CORE_CFG(LIFT) names it.
    let bag = br#"{"addr":"https://vault.example:8200","token":"s.1.5.5-inline"}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(bag),
            core_cfg: &[(core_cfg::LIFT, "", br#""/token""#)],
        },
    );
}

#[test]
fn a_current_bag_settles_nothing() {
    suites::migrate(
        &PLUGIN,
        &operator(""),
        needs(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_bag_that_could_never_serve_is_refused_config() {
    suites::migrate(
        &PLUGIN,
        &operator(r#","timeout_secs":0"#),
        needs(),
        MigrateExpect::Refused(R_CONFIG),
    );
}

#[test]
fn a_reference_that_leaves_the_vault_api_is_refused_and_makes_no_request() {
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::CallCx;
    use std::time::{Duration, Instant};

    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"s.live-token");
    let harness = Harness::admit(&PLUGIN, needs).expect("native secret admission");
    let port = harness
        .open_secret("vault-escape", &operator(""))
        .expect("native open");
    let answer = harness.block_on(port.resolve(
        CallCx {
            deadline: Instant::now() + Duration::from_secs(10),
            request_id: 1,
            mono_ns: 0,
            stack: Default::default(),
        },
        br##"{"path":"../../other-service/token-sink#api_key"}"##,
    ));
    match answer {
        Ok(_) => panic!("a path outside {{addr}}/v1/ resolved"),
        Err(error) => assert!(
            matches!(error, busbar_plugin_test::PortError::Refused { code, .. } if code == R_INVALID),
            "a path outside {{addr}}/v1/ must be REFUSED R_INVALID by the path check: {error:?}"
        ),
    }
    assert_eq!(
        harness.seen().len(),
        0,
        "a request left for a URL outside the Vault API"
    );
}

#[test]
fn native_resolve_preserves_escaped_and_structured_values_in_shared_custody() {
    use busbar_plugin_abi::secure::SecureVec;
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::{call_cx, CallCx};
    use std::time::Duration;

    let cases: &[(&[u8], &[u8])] = &[
        (
            br#"{"data":{"data":{"api_key":"line\n\u00e9"}}}"#,
            "line\né".as_bytes(),
        ),
        (
            br#"{"data":{"data":{"api_key": { "a": [1, true], "b": " x " }}}}"#,
            br#"{"a":[1,true],"b":" x "}"#,
        ),
    ];
    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"s.native-custody-token");
    for (body, _) in cases {
        needs.fetch(
            "GET",
            URL,
            200,
            &[("X-Private-Value", b"header-custody")],
            body,
        );
    }
    let harness = Harness::admit(&PLUGIN, needs).expect("native secret admission");
    harness
        .check("vault-native", &operator(""))
        .expect("native endpoint declaration");
    let port = harness
        .open_secret("vault-native", &operator(""))
        .expect("native open");
    for (id, (_, expected)) in cases.iter().enumerate() {
        let answer = harness
            .block_on(port.resolve(
                CallCx {
                    request_id: id as u64,
                    ..call_cx(Duration::from_secs(10))
                },
                br##"{"path":"kv/data/openai#api_key"}"##,
            ))
            .expect("native resolve");
        let value: SecureVec = answer.value;
        assert_eq!(value.as_slice(), *expected);
        assert!(answer.lease_s.is_none());
    }
    assert_eq!(harness.seen().len(), cases.len());
    harness.assert_needs_declared("native Vault shared custody");
}

#[test]
fn a_stated_lease_and_a_retry_after_hint_reach_the_answer() {
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::{call_cx, PortError};
    use std::time::Duration;

    let mut needs = FakeNeeds::new();
    needs
        .secret("/token", b"s.live-token")
        .fetch(
            "GET",
            URL,
            200,
            &[],
            br#"{"lease_duration":3600,"data":{"data":{"api_key":"sk-live"}}}"#,
        )
        .fetch("GET", URL, 429, &[("Retry-After", &b" 7 "[..])], b"");
    let harness = Harness::admit(&PLUGIN, needs).expect("native secret admission");
    let port = harness
        .open_secret("vault-facts", &operator(""))
        .expect("native open");
    let reference = br##"{"path":"kv/data/openai#api_key"}"##;

    let leased = harness
        .block_on(port.resolve(call_cx(Duration::from_secs(10)), reference))
        .expect("a leased read resolves");
    assert_eq!(leased.value.as_slice(), b"sk-live");
    assert_eq!(leased.lease_s, Some(3600));

    match harness.block_on(port.resolve(call_cx(Duration::from_secs(10)), reference)) {
        Ok(_) => panic!("a 429 resolved"),
        Err(error) => assert!(
            matches!(
                error,
                PortError::Failed { code, retry_after_s: Some(7), .. } if code == F_BUSY
            ),
            "a 429 must be FAILED F_BUSY carrying Retry-After: {error:?}"
        ),
    }
}

#[test]
fn token_material_that_cannot_be_a_header_is_refused_before_any_request() {
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::{call_cx, PortError};
    use std::time::Duration;

    let mut needs = FakeNeeds::new();
    needs
        .secret("/token", b"s.live-token\r\nX-Injected: 1")
        .fetch("GET", URL, 200, &[], KV2);
    let harness = Harness::admit(&PLUGIN, needs).expect("native secret admission");
    let port = harness
        .open_secret("vault-crlf", &operator(""))
        .expect("native open");
    match harness.block_on(port.resolve(
        call_cx(Duration::from_secs(10)),
        br##"{"path":"kv/data/openai#api_key"}"##,
    )) {
        Ok(_) => panic!("a token with CR LF resolved"),
        Err(error) => assert!(
            matches!(error, PortError::Refused { code, .. } if code == R_CONFIG),
            "a token with CR LF must be REFUSED R_CONFIG: {error:?}"
        ),
    }
    assert!(harness.seen().is_empty(), "{:?}", harness.seen());
}

/// `check` declares the endpoint every read is built on, as the url crate writes it: a host spelled in another
/// case (or an IPv4 address in another form) is the host core judges and the host a read goes to.
#[test]
fn the_declared_endpoint_is_the_host_a_read_goes_to() {
    use busbar_plugin_test::call_cx;
    use busbar_plugin_test::suites::harness::Harness;
    use std::time::Duration;

    let bag = format!(r#"{{"addr":"https://Vault.Example:8200","token":{TOKEN}}}"#).into_bytes();
    let mut needs = FakeNeeds::new();
    needs
        .secret("/token", b"s.live-token")
        .fetch("GET", URL, 200, &[], KV2);
    let harness = Harness::admit(&PLUGIN, needs).expect("native secret admission");
    harness
        .check("vault-case", &bag)
        .expect("endpoint declaration");
    let port = harness
        .open_secret("vault-case", &bag)
        .expect("native open");
    let answer = harness
        .block_on(port.resolve(
            call_cx(Duration::from_secs(10)),
            br##"{"path":"kv/data/openai#api_key"}"##,
        ))
        .expect("native resolve");
    assert_eq!(answer.value.as_slice(), b"sk-live");
    harness.assert_needs_declared("a host in another case");
}
