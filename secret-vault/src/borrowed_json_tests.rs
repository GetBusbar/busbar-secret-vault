// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for borrowed-JSON response scanning and settings migration edge cases.

use crate::{judge, migrate};
use busbar_plugin_sdk::fail::{
    failed::F_PROTOCOL,
    refused::{R_INVALID, R_NOT_FOUND},
};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::types::Status;
use sonic_rs::JsonValueTrait as _;

/// `(status, code)` pair: codes overlap across `REFUSED` and `FAILED` (e.g. `R_NOT_FOUND` == `F_PROTOCOL` == 3).
type Class = (Status, u32);
const INVALID: Class = (Status::REFUSED, R_INVALID);
const NOT_FOUND: Class = (Status::REFUSED, R_NOT_FOUND);
const PROTOCOL: Class = (Status::FAILED, F_PROTOCOL);

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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

fn ported(body: &[u8]) -> Result<String, Class> {
    extract(body)
        .map(|value| String::from_utf8(value.to_vec()).unwrap())
        .map_err(|error| (error.status(), error.code()))
}

// Compatibility oracle using sonic_rs::get (never used in production; LazyValue lacks wiping custody).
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
        let bytes = body.as_bytes();
        assert_eq!(ported(bytes), original_selection(bytes), "{body}");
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
            assert_eq!(ported(body.as_bytes()), expected, "depth {depth}");
        }
    }
}

#[test]
fn mixed_nesting_past_the_inline_stack_is_tracked_level_by_level() {
    // `true` opens an object; seven levels never line up with a 64-level word.
    const KINDS: [bool; 7] = [true, false, false, true, true, false, true];
    for depth in [2047, 2048, 2049, 2112, 4096] {
        let mut nested = String::new();
        for level in 0..depth {
            nested.push_str(if KINDS[level % 7] { r#"{"a":"# } else { "[" });
        }
        nested.push('0');
        for level in (0..depth).rev() {
            nested.push(if KINDS[level % 7] { '}' } else { ']' });
        }
        let skipped = format!(r#"{{"unknown":{nested},"data":{{"data":{{"key":"value"}}}}}}"#);
        assert_eq!(
            ported(skipped.as_bytes()).as_deref(),
            Ok("value"),
            "{depth}"
        );
        let selected = format!(r#"{{"data":{{"data":{{"key":{nested}}}}}}}"#);
        assert!(
            ported(selected.as_bytes()).as_ref() == Ok(&nested),
            "{depth}"
        );
    }
}

#[test]
fn original_response_checked_skip_accepts_trailing_input_and_undecoded_unicode() {
    // Preserve sonic_rs::get's checked-skip permissiveness for trailing bytes and undecoded escapes.
    let bodies: [&[u8]; 6] = [
        br#"{"data":{"data":{"key":"value"}}} trailing"#,
        br#"{"data":{"data":{"key":"value"}},"ignored":"\ud800"}"#,
        br#"{"data":{"data":{"key":"value"}},"ignored":"\uZZZZ"}"#,
        br#"{"data":{"data":{"key":"value","\ud800":0}}}"#,
        br#"{"data":{"data":{"key":"value"}},"\ud800":0}"#,
        b"{\"data\":{\"data\":{\"key\":\"value\"}}}\xff",
    ];
    for body in bodies {
        assert_eq!(original_selection(body).unwrap(), "value");
        assert_eq!(extract(body).unwrap().as_slice(), b"value");
    }
}

#[test]
fn selected_containers_preserve_unicode_escapes_and_skip_unrelated_fields() {
    let body = br#"{"data":{"data":{
        "before":["\uZZZZ"],
        "key":{ "\ud83d\ude80": [ "\u0061", "\\uZZZZ" ] },
        "after":{"\ud800":0}
    }}}"#;
    assert_eq!(
        extract(body).unwrap().as_slice(),
        br#"{"\ud83d\ude80":["\u0061","\\uZZZZ"]}"#
    );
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
fn compact_output_handles_escaped_quotes_and_backslashes_in_strings() {
    let cases: [(&[u8], &[u8]); 3] = [
        (
            br#"{"data":{"data":{"key":[ "a \" b", "c\\", "d\\\\\" e", { "k\" \\": " \t\n\\\"" } ]}}}"#,
            br#"["a \" b","c\\","d\\\\\" e",{"k\" \\":" \t\n\\\""}]"#,
        ),
        (
            b"{\"data\":{\"data\":{\"key\":{\n\t\"slash\":\t\"end\\\\\",\r\n\t\"quote\":\t\"say \\\"hi there\\\"\"\n}}}}",
            br#"{"slash":"end\\","quote":"say \"hi there\""}"#,
        ),
        (
            br#"{"data":{"data":{"key":{"a\\":"b \" c"}}}}"#,
            br#"{"a\\":"b \" c"}"#,
        ),
    ];
    for (body, want) in cases {
        assert_eq!(
            extract(body).unwrap().as_slice(),
            want,
            "{}",
            std::str::from_utf8(body).unwrap()
        );
    }
}

#[test]
fn migration_typed_shape_duplicate_null_unknown_and_numeric_rules_are_retained() {
    for bag in [
        r#"{"addr":"https://v","token":{"$secret":1}}"#,
        r#"{"addr":"https://v","token":{"$secret":65535},"ca_cert_pem":null}"#,
        r#"{"addr":"https://v","token":{"$secret":1},"timeout_secs":18446744073709551615}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":1}}"#,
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
        r#"{"addr":"https://v","token":{"$secret":1e0}}"#,
        r#"{"addr":"https://v","token":{"$secret":"\u0031"}}"#,
        r#"{"addr":"https://v","token":{"$secret":1,"other":"hidden"}}"#,
        r#"{"addr":"https://v","token":"value","unknown":{"x":"\u0061"}}"#,
        r#"{"addr":"https://v","token":"value","ca_cert_pem":null,"ca_cert_pem":null}"#,
        // Explicit `timeout_secs: null` is refused, not treated as absent.
        r#"{"addr":"https://v","token":{"$secret":1},"timeout_secs":null}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":null,"timeout_secs":1}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":"\u0031"}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":1.0}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":1e3}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":0}"#,
        r#"{"addr":"https://v","token":"value","timeout_secs":18446744073709551616}"#,
        r#"{"addr":"https://v","token":"value","ca_cert_pem":{"$trust":1,"unknown":0}}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":1.0}}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":1e0}}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":0}}"#,
        r#"{"addr":"https://v","token":"a\u0062","ca_cert_pem":{"$trust":65536}}"#,
        r#"{"addr":"https://v","token":"value"} trailing"#,
    ] {
        assert!(migrate::read(bag.as_bytes()).is_err(), "{bag}");
    }
    for depth in [0, 1, 2, 252, 253, 254, 255, 256, 1024] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        for field in ["token", "timeout_secs", "ca_cert_pem", "unknown"] {
            // Every other field sits in a bag that is otherwise complete, so only its own value can refuse it.
            let token = if field == "token" {
                ""
            } else {
                r#""token":{"$secret":1},"#
            };
            let bag = format!(r#"{{"addr":"https://v",{token}"{field}":{nested}}}"#);
            assert!(
                migrate::read(bag.as_bytes()).is_err(),
                "{field} depth {depth}"
            );
        }
    }
}

#[test]
fn canonical_migration_decodes_then_serializes_every_string_escape() {
    let read = migrate::read(
        br#"{"addr":"https://v","token":"a\"\\\/\t\u00e9\ud83d\ude80","timeout_secs":3}"#,
    )
    .unwrap();
    let migrate::TokenSource::Literal(token) = read.token else {
        panic!("literal token expected")
    };
    assert_eq!(token.as_slice(), "a\"\\/\té🚀".as_bytes());
    assert_eq!(
        read.settled.unwrap().config.as_slice(),
        "{\"addr\":\"https://v\",\"token\":\"a\\\"\\\\/\\té🚀\"}".as_bytes()
    );
    for control in [r"\b", r"\f", r"\n", r"\r", r"\u0000", r"\u007f"] {
        let bag = format!(r#"{{"addr":"https://v","token":"a{control}b","timeout_secs":3}}"#);
        let Err(err) = migrate::read(bag.as_bytes()) else {
            panic!("expected control-character refusal for {control}");
        };
        assert!(err.contains("control character"), "{control}: {err}");
    }
}
