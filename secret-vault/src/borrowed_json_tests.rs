// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Freeze the existing typed migration and checked-skip response contracts separately.
//! Fixtures use public synthetic text.

use crate::{judge, migrate};
use busbar_plugin_sdk::fail::{
    failed::F_PROTOCOL,
    refused::{R_INVALID, R_NOT_FOUND},
};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::types::Status;
use sonic_rs::JsonValueTrait as _;

/// An answer's class: its status and its code. A code alone does not tell them apart (R_NOT_FOUND and F_PROTOCOL
/// are both 3), and a refusal is final where a failure is retried.
type Class = (Status, u32);
const INVALID: Class = (Status::REFUSED, R_INVALID);
const NOT_FOUND: Class = (Status::REFUSED, R_NOT_FOUND);
const PROTOCOL: Class = (Status::FAILED, F_PROTOCOL);

fn extract(body: &[u8]) -> Result<SecureVec, busbar_plugin_sdk::fail::Fail> {
    judge::judge(
        "kv/data/test",
        "key",
        "https://vault.test/v1/kv/data/test",
        200,
        None,
        body,
        |value| SecureVec::from(value),
    )
}

// The pre-port selector, intentionally retained only as a functional compatibility oracle.
// It is never called with a Q24 canary: LazyValue and String do not provide custody.
fn original_selection(body: &[u8]) -> Result<String, Class> {
    match sonic_rs::get(body, std::iter::empty::<&str>()) {
        Ok(root) if root.is_object() => {}
        Ok(_) => return Err(INVALID),
        Err(_) => return Err(PROTOCOL),
    }
    match sonic_rs::get(body, ["data", "data"]) {
        Ok(data) if data.is_object() => {}
        _ => return Err(INVALID),
    }
    let value = sonic_rs::get(body, ["data", "data", "key"]).map_err(|error| {
        if error.is_not_found() {
            NOT_FOUND
        } else {
            PROTOCOL
        }
    })?;
    if value.is_null() {
        return Err(INVALID);
    }
    if value.is_str() {
        let text: String = sonic_rs::from_str(value.as_raw_str()).map_err(|_| PROTOCOL)?;
        return if text.is_empty() {
            Err(INVALID)
        } else {
            Ok(text)
        };
    }
    // Raw fixture values have no insignificant whitespace; their lexemes must be retained.
    Ok(value.as_raw_str().to_owned())
}

#[test]
fn response_shape_first_decoded_key_and_late_syntax_match_the_original_selector() {
    for body in [
        "null",
        "[]",
        "true",
        "{}",
        r#"{"data":null}"#,
        r#"{"data":[]}"#,
        r#"{"data":{"data":null}}"#,
        r#"{"data":{"data":[]}}"#,
        r#"{"data":{"data":{}}}"#,
        r#"{"data":{"data":{"key":null,"key":"later"}}}"#,
        r#"{"data":{"data":{"key":"","key":"later"}}}"#,
        r#"{"data":{"data":{"key":"first","k\u0065y":"later"}}}"#,
        r#"{"data":{"data":{"k\u0065y":"first","key":"later"}}}"#,
        r#"{"data":null,"data":{"data":{"key":"later"}}}"#,
        r#"{"data":{"data":null,"data":{"key":"later"}}}"#,
        r#"{"d\u0061ta":{"data":{"key":"first"}},"data":null}"#,
        r#"{"data":{"d\u0061ta":{"key":"first"},"data":null}}"#,
        r#"{"data":{"data":{"key":false}}}"#,
        r#"{"data":{"data":{"key":-0}}}"#,
        r#"{"data":{"data":{"key":1e400}}}"#,
        r#"{"data":{"data":{"key":18446744073709551616}}}"#,
        r#"{"data":{"data":{"key":[1,{"x":"a\u0062"}]}}}"#,
        r#"{"data":{"data":{"key":"a\u0062\n\ud83d\ude80"}},"unknown":{"x":"\u0061"}}"#,
        r#"{"data":{"data":{"key":"first"}},"unknown":"bad\q"}"#,
        r#"{"data":null,"unknown":"bad\q"}"#,
        r#"{"data":{"data":{}},"unknown":"\ud800"}"#,
        r#"{"data":{"data":{"key":null}},"unknown":[1,]}"#,
        r#"{"data":{"data":{"key":"first"}}} trailing"#,
    ] {
        let actual = extract(body.as_bytes())
            .map(|value| String::from_utf8(value.to_vec()).unwrap())
            .map_err(|error| (error.status(), error.code()));
        assert_eq!(actual, original_selection(body.as_bytes()), "{body}");
    }
}

#[test]
fn response_checked_skip_depth_remains_independent_of_native_dom_limits() {
    for depth in [0, 1, 2, 252, 253, 254, 255, 256, 1024] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        for body in [
            format!(r#"{{"data":{{"data":{{"key":"value"}}}},"unknown":{nested}}}"#),
            format!(r#"{{"data":{{"data":{{"key":{nested}}}}}}}"#),
        ] {
            let expected = original_selection(body.as_bytes());
            assert!(expected.is_ok(), "checked-skip depth {depth}");
            let actual = extract(body.as_bytes())
                .map(|value| String::from_utf8(value.to_vec()).unwrap())
                .map_err(|error| (error.status(), error.code()));
            assert_eq!(actual, expected, "depth {depth}");
        }
    }
}

#[test]
fn original_response_checked_skip_accepts_trailing_input_and_undecoded_unicode() {
    // These are the old get API's actual boundaries, even where they are more permissive than
    // from_slice_borrowed. A custody port may not silently tighten them.
    for body in [
        r#"{"data":{"data":{"key":"value"}}} trailing"#,
        r#"{"data":{"data":{"key":"value"}},"ignored":"\ud800"}"#,
        r#"{"data":{"data":{"key":"value"}},"ignored":"\uZZZZ"}"#,
        r#"{"data":{"data":{"key":"value","\ud800":0}}}"#,
        r#"{"data":{"data":{"key":"value"}},"\ud800":0}"#,
    ] {
        assert_eq!(original_selection(body.as_bytes()).unwrap(), "value");
        assert_eq!(extract(body.as_bytes()).unwrap().as_slice(), b"value");
    }
    let mut body = br#"{"data":{"data":{"key":"value"}}}"#.to_vec();
    body.push(0xff);
    assert_eq!(original_selection(&body).unwrap(), "value");
    assert_eq!(extract(&body).unwrap().as_slice(), b"value");
}

#[test]
fn compact_output_preserves_string_whitespace_and_exact_number_lexemes() {
    let body = br#"{ "data": { "data": { "key": [ 1e400, -0, { "a\u0062": "a b\n c" } ] } } }"#;
    assert_eq!(
        extract(body).unwrap().as_slice(),
        br#"[1e400,-0,{"a\u0062":"a b\n c"}]"#
    );
}

#[test]
fn migration_typed_shape_duplicate_null_unknown_and_numeric_rules_are_retained() {
    for bag in [
        r#"{"addr":"https://v","token":{"$secret":1}}"#,
        r#"{"addr":"https://v","token":{"$secret":65535},"ca_cert_pem":null}"#,
        r#"{"addr":"https://v","token":{"$secret":1},"timeout_secs":18446744073709551615}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":0}}"#,
        r#"{"addr":"https://v","to\u006ben":"a\u0062"}"#,
    ] {
        assert!(migrate::read(bag.as_bytes()).is_ok(), "{bag}");
    }
    for bag in [
        "null",
        "[]",
        "{}",
        r#"{"addr":"https://v"}"#,
        r#"{"addr":"https://v","token":null}"#,
        r#"{"addr":"https://v","token":""}"#,
        r#"{"addr":"https://v","token":"first","to\u006ben":"later"}"#,
        r#"{"addr":"https://v","token":{"$secret":1,"$se\u0063ret":2}}"#,
        r#"{"addr":"https://v","token":{"$secret":0}}"#,
        r#"{"addr":"https://v","token":{"$secret":65536}}"#,
        r#"{"addr":"https://v","token":{"$secret":1.0}}"#,
        r#"{"addr":"https://v","token":{"$secret":"\u0031"}}"#,
        r#"{"addr":"https://v","token":{"$secret":1,"other":"hidden"}}"#,
        r#"{"addr":"https://v","token":"value","unknown":{"x":"\u0061"}}"#,
        r#"{"addr":"https://v","token":"value","ca_cert_pem":null,"ca_cert_pem":null}"#,
        // A written `timeout_secs` must hold a whole number: null is refused, never read as absent
        // (settings.schema.json: integer, minimum 1).
        r#"{"addr":"https://v","token":{"$secret":1},"timeout_secs":null}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":null,"timeout_secs":1}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":"\u0031"}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":1e3}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":0}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":18446744073709551616}"#,
        r#"{"addr":"https://v","token":"value","ca_cert_pem":{"$trust":1,"unknown":0}}"#,
        r#"{"addr":"https://v","token":"value"} trailing"#,
    ] {
        assert!(migrate::read(bag.as_bytes()).is_err(), "{bag}");
    }
    for depth in [0, 1, 2, 252, 253, 254, 255, 256, 1024] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        for field in ["token", "timeout_secs", "ca_cert_pem", "unknown"] {
            let bag = format!(r#"{{"addr":"https://v","{field}":{nested}}}"#);
            assert!(
                migrate::read(bag.as_bytes()).is_err(),
                "{field} depth {depth}"
            );
        }
    }
}

#[test]
fn canonical_migration_decodes_then_serializes_every_string_escape() {
    let read = migrate::read(br#"{"addr":"https://v","token":"a\"\\\/\b\f\n\r\t\u0000\u007f\u00e9\ud83d\ude80","timeout_secs":3}"#).unwrap();
    let migrate::TokenSource::Literal(token) = read.token else {
        panic!("literal token expected")
    };
    assert_eq!(
        token.as_slice(),
        "a\"\\/\u{8}\u{c}\n\r\t\0\u{7f}é🚀".as_bytes()
    );
    assert_eq!(
        read.settled.unwrap().config.as_slice(),
        "{\"addr\":\"https://v\",\"token\":\"a\\\"\\\\/\\b\\f\\n\\r\\t\\u0000\u{7f}é🚀\"}"
            .as_bytes()
    );
}

/// Q24 under the sdk's allocation watch (`ffi::test_watch`): every block freed while it is armed is scanned for
/// the canary, and the canary is written only into guarded storage, so a block that still holds it when freed is
/// an unwiped copy.
mod q24 {
    use super::*;
    use busbar_plugin_sdk::ffi::test_watch::Watch;

    #[global_allocator]
    static WATCH: Watch = Watch::new();

    const CANARY: &[u8] = b"busbar-q24-canary-0123456789abcd";
    const PAYLOAD_LEN: usize = 128;
    const OFFSET: usize = 32;

    /// How many blocks freed while `f` ran still held the canary.
    fn unwiped(f: impl FnOnce()) -> usize {
        WATCH.armed(CANARY, f).blocks_containing_canary
    }

    fn document(escaped: bool, prefix: &[u8], suffix: &[u8]) -> SecureVec {
        let mut value = SecureVec::zeroed(PAYLOAD_LEN);
        value.fill(b'P');
        value[OFFSET..OFFSET + CANARY.len()].copy_from_slice(CANARY);
        let mut body = SecureVec::new();
        body.extend_from_slice(prefix);
        for &byte in value.iter() {
            if escaped {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                body.extend_from_slice(br"\u00");
                body.extend_from_slice(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]);
            } else {
                body.extend_from_slice(&[byte]);
            }
        }
        body.extend_from_slice(suffix);
        body
    }

    #[test]
    fn migration_success_releases_decoded_and_canonical_literal_copies() {
        for escaped in [false, true] {
            let leaked = unwiped(|| {
                let input = document(
                    escaped,
                    br#"{"addr":"https://v","token":""#,
                    br#"","timeout_secs":3}"#,
                );
                let read = migrate::read(&input).unwrap();
                let migrate::TokenSource::Literal(token) = &read.token else {
                    panic!("literal expected")
                };
                assert_eq!(token.len(), PAYLOAD_LEN);
                std::hint::black_box(read.settled.as_ref().unwrap().config.as_slice());
            });
            assert_eq!(
                leaked, 0,
                "Vault migration decoded token and canonical JSON drop"
            );
        }
    }

    #[test]
    fn migration_late_failures_keep_only_sanitized_errors_alive() {
        for suffix in [
            br#""}"#.as_slice(),
            br#"","addr":"https://v","timeout_secs":"wrong"}"#,
            br#"","addr":"https://v","token":"duplicate"}"#,
            br#"","addr":"https://v","unknown":"bad\q"}"#,
            br#"","addr":"https://v"} trailing"#,
        ] {
            let leaked = unwiped(|| {
                let input = document(true, br#"{"token":""#, suffix);
                let error = migrate::read(&input).err().expect("late migration refusal");
                std::hint::black_box(error.as_str());
            });
            assert_eq!(leaked, 0, "Vault incomplete bag with retained error");
        }
    }

    #[test]
    fn response_success_releases_escaped_selected_values_and_compacted_objects() {
        for (prefix, suffix) in [
            (
                br#"{"data":{"data":{"key":""#.as_slice(),
                br#""}}}"#.as_slice(),
            ),
            (
                br#"{"data":{"data":{"key":{"nested":""#.as_slice(),
                br#""}}}}"#.as_slice(),
            ),
        ] {
            for escaped in [false, true] {
                let leaked = unwiped(|| {
                    let input = document(escaped, prefix, suffix);
                    let result = extract(&input).unwrap();
                    std::hint::black_box(result.as_slice());
                });
                assert_eq!(leaked, 0, "Vault selected string or compact object drop");
            }
        }
    }

    #[test]
    fn response_late_syntax_failure_keeps_only_sanitized_errors_alive() {
        for suffix in [
            br#""}},"unknown":"bad\q"}"#.as_slice(),
            br#""}},"unknown":tru}"#,
            br#""}},"unknown":[1,]}"#,
        ] {
            let leaked = unwiped(|| {
                let input = document(false, br#"{"data":{"data":{"key":""#, suffix);
                let error = extract(&input).unwrap_err();
                assert_eq!(error.code(), F_PROTOCOL);
                std::hint::black_box(error.text());
            });
            assert_eq!(leaked, 0, "Vault late JSON failure with retained error");
        }
    }

    #[test]
    fn unwind_after_real_migration_and_extraction_drops_all_owners() {
        for migration in [false, true] {
            let leaked = unwiped(|| {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if migration {
                        let input = document(true, br#"{"addr":"https://v","token":""#, br#""}"#);
                        let read = migrate::read(&input).unwrap();
                        std::hint::black_box(&read);
                        panic!("static Vault unwind probe");
                    } else {
                        let input = document(true, br#"{"data":{"data":{"key":""#, br#""}}}"#);
                        let value = extract(&input).unwrap();
                        std::hint::black_box(value.as_slice());
                        panic!("static Vault unwind probe");
                    }
                }));
                assert!(result.is_err());
            });
            assert_eq!(leaked, 0, "Vault real consumer unwind");
        }
    }

    #[test]
    fn scanner_detects_an_unwiped_copy_from_the_real_selected_value() {
        let leaked = unwiped(|| {
            let copy = {
                let input = document(true, br#"{"data":{"data":{"key":""#, br#""}}}"#);
                extract(&input).unwrap().as_slice().to_vec()
            };
            drop(std::hint::black_box(copy));
        });
        assert!(leaked > 0, "Vault unwiped final-value negative control");
    }
}
