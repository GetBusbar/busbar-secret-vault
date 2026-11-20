// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for Vault reference parsing, URL guards, response judging, migration, and schemas.

use busbar_plugin_sdk::fail::{
    fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S},
    failed::{F_BUSY, F_INTERNAL, F_LIMIT, F_PROTOCOL, F_UPSTREAM},
    refused::{R_DENIED, R_INVALID, R_NOT_FOUND},
    Fail,
};
use busbar_plugin_sdk::typed::CoreSection;
use busbar_plugin_sdk::types::Status;

use crate::judge::{judge, judge_with_lease, lease_s, stack_wipes, MAX_RESPONSE_BYTES};
use crate::migrate::{self, TokenSource};
use crate::reference::{self, api, base, is_a_server_url, request_url};

const URL: &str = "https://vault.example:8200/v1/kv/data/openai";

fn refused(f: &Fail, code: u32) {
    assert_eq!(f.status(), Status::REFUSED, "{}", f.text());
    assert_eq!(f.code(), code, "{}", f.text());
}

fn failed(f: &Fail, code: u32) {
    assert_eq!(f.status(), Status::FAILED, "{}", f.text());
    assert_eq!(f.code(), code, "{}", f.text());
}

fn ok(status: u16, body: &str) -> Result<Vec<u8>, Fail> {
    ok_bytes(status, body.as_bytes())
}

fn ok_bytes(status: u16, body: &[u8]) -> Result<Vec<u8>, Fail> {
    judge(
        "kv/data/openai",
        "api_key",
        URL,
        status,
        None,
        body,
        <[u8]>::to_vec,
    )
}

fn judge_lease(body: &[u8]) -> Result<(Vec<u8>, Option<u64>), Fail> {
    judge_with_lease(
        "kv/data/app",
        "api_key",
        "https://vault.example/v1/kv/data/app",
        200,
        None,
        body,
        |value, lease| (value.to_vec(), lease),
    )
}

fn kv2(data: &str) -> String {
    format!(r#"{{"data":{{"data":{data},"metadata":{{"version":3}}}}}}"#)
}

#[test]
fn values_that_need_no_transformation_are_lent_from_the_body() {
    let lent = |data: &str| {
        let body = kv2(data);
        let body = body.as_bytes();
        judge("kv/data/openai", "api_key", URL, 200, None, body, |v| {
            body.as_ptr_range().contains(&v.as_ptr())
        })
        .unwrap()
    };
    assert!(lent(r#"{"api_key":"shared-custody"}"#));
    assert!(lent(r#"{"api_key":-1.50e+3}"#));
    assert!(lent(r#"{"api_key":false}"#));
    assert!(lent(r#"{"api_key":{"nested":["a b",1]}}"#));
    // Decoding escapes and removing insignificant whitespace each require a wiped buffer.
    assert!(!lent(r#"{"api_key":"line\n"}"#));
    assert!(!lent(r#"{"api_key": [1, 2]}"#));
}

#[test]
fn a_hash_suffix_names_the_field_and_splits_on_the_last_hash() {
    let selection = reference::parse(br##"{"path":"kv/data/openai#api_key"}"##).unwrap();
    assert_eq!(selection.parts(), ("kv/data/openai", "api_key"));
    let selection = reference::parse(br##"{"path":"kv/data/a#b#c"}"##).unwrap();
    assert_eq!(selection.parts(), ("kv/data/a#b", "c"));
}

#[test]
fn an_explicit_field_wins_and_keeps_the_path_whole() {
    let selection =
        reference::parse(br##"{"path":"kv/data/openai#ignored","field":"api_key"}"##).unwrap();
    assert_eq!(selection.parts(), ("kv/data/openai#ignored", "api_key"));
}

#[test]
fn a_malformed_reference_is_refused_invalid_before_any_request() {
    let cases: &[(&[u8], &str)] = &[
        (br#"{}"#, ""),
        (br#"{"field":"x"}"#, ""),
        (br#"{"path":"kv/data/openai"}"#, "#<field>"),
        (br##"{"path":"kv/data/openai#"}"##, ""),
        (br##"{"path":"#field"}"##, ""),
        (br#"{"path":"  ","field":"x"}"#, ""),
        (br##"{"path":"#app","field":"x"}"##, ""),
        (br##"{"path":" #app","field":"x"}"##, ""),
        (br##"{"path":"#app#field"}"##, "must not be blank"),
        (br##"{"path":" #app#field"}"##, "must not be blank"),
        (br#"{"path":"kv/data/openai","field":" "}"#, ""),
        (br#"{"path":"kv/data/openai","field":7}"#, ""),
        (
            br##"{"path":"kv/data/openai#api_key","field":null}"##,
            "a string `field`",
        ),
        (
            br#"{"path":"kv/data/openai","field":null}"#,
            "a string `field`",
        ),
        (br#"{"path":7}"#, ""),
        (br#"{"path":"kv/data/openai","field":"x","other":"y"}"#, ""),
        (br#"["kv/data/openai#x"]"#, ""),
        (b"not json", ""),
        (b"", ""),
    ];
    for &(bad, says) in cases {
        let err = reference::parse(bad).expect_err(std::str::from_utf8(bad).unwrap());
        refused(&err, R_INVALID);
        assert!(err.text().contains(says), "{}", err.text());
    }
}

#[test]
fn the_url_is_normalised_as_the_url_crate_parsed_it() {
    let b = api(&base("https://vault.example:8200/"));
    for (path, want) in [
        (
            "kv/data/openai",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
        (
            "/kv/data/openai",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
        (
            "kv\\data\\openai",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
        (
            "kv/./data/x/../openai",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
        (
            "kv/data/openai#frag",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
        (
            "kv/data/o?version=2",
            "https://vault.example:8200/v1/kv/data/o?version=2",
        ),
        ("kv/data/a b", "https://vault.example:8200/v1/kv/data/a%20b"),
        (
            "kv/da\tta/\nopenai",
            "https://vault.example:8200/v1/kv/data/openai",
        ),
    ] {
        assert_eq!(request_url(&b, path).unwrap(), want, "{path}");
    }
}

fn url_of(addr: &str, path: &str) -> Result<String, Fail> {
    request_url(&api(&base(addr)), path)
}

fn url_parsed_whole(addr: &str, path: &str) -> Option<String> {
    let raw = format!("{}/v1/{}", base(addr), path.trim_start_matches('/'));
    let mut parsed = url::Url::parse(&raw).ok()?;
    parsed.set_fragment(None);
    Some(parsed.into())
}

#[test]
fn an_at_sign_or_query_backslash_core_would_refuse_is_percent_encoded() {
    for (addr, path, want) in [
        (
            "https://vault.internal:8200",
            "kv/data/users/alice@example.com",
            "https://vault.internal:8200/v1/kv/data/users/alice%40example.com",
        ),
        (
            "https://gw.example/vault",
            "kv/data/@a@/b?by=c@d",
            "https://gw.example/vault/v1/kv/data/%40a%40/b?by=c%40d",
        ),
        (
            "https://vault.internal:8200",
            r"kv/data/x?a=\b",
            "https://vault.internal:8200/v1/kv/data/x?a=%5Cb",
        ),
        (
            "https://vault.internal:8200",
            "kv/data/users/alice%40example.com",
            "https://vault.internal:8200/v1/kv/data/users/alice%40example.com",
        ),
        (
            "https://vault.internal:8200",
            "\\kv\\data\\app",
            "https://vault.internal:8200/v1/kv/data/app",
        ),
    ] {
        assert_eq!(url_of(addr, path).unwrap(), want, "{path}");
    }
}

#[test]
fn the_request_url_is_the_one_the_whole_parse_gave() {
    let addrs = [
        "https://vault.example:8200",
        "https://vault.example:8200/",
        "https://VAULT.Example:443",
        "http://vault.example:80/",
        "http://127.0.0.1:8200",
        "https://[::1]:8200",
        "https://user:hunter2@vault.example:8200",
        "https://gw.example/vault",
        "https://gw.example/a/../vault//",
        "https://gw.example/va ult",
        "https://xn--bcher-kva.example",
    ];
    let paths = [
        "kv/data/openai",
        "/kv/data/openai",
        "//kv/data/openai",
        "kv\\data\\openai",
        "kv/./data/x/../openai",
        "kv/data/openai#frag",
        "kv/data/o?version=2",
        "kv/data/o?version=2#frag",
        "kv/data/a b",
        "kv/da\tta/\nopenai",
        "kv/data/%7Bx%7D/é",
        "kv/data/a..b/.hidden",
        "../v1/kv/data/y",
    ];
    for addr in addrs {
        for path in paths {
            let whole = url_parsed_whole(addr, path).expect(addr);
            assert_eq!(url_of(addr, path).unwrap(), whole, "{addr} {path:?}");
        }
    }
}

#[test]
fn explicit_and_suffix_references_with_fragment_build_the_same_request_url() {
    let explicit = reference::parse(br#"{"path":"kv/data/app #key","field":"key"}"#).unwrap();
    let suffix = reference::parse(br#"{"path":"kv/data/app #key"}"#).unwrap();
    assert_eq!(explicit.parts(), ("kv/data/app #key", "key"));
    assert_eq!(suffix.parts(), ("kv/data/app ", "key"));
    let prefix = api(&base("https://vault.example:8200"));
    assert_eq!(
        request_url(&prefix, explicit.parts().0).unwrap(),
        "https://vault.example:8200/v1/kv/data/app"
    );
    assert_eq!(
        request_url(&prefix, explicit.parts().0).unwrap(),
        request_url(&prefix, suffix.parts().0).unwrap()
    );
}

#[test]
fn a_reference_that_leaves_the_vault_api_is_refused_before_any_request() {
    for (addr, path) in [
        ("https://vault.example:8200", ".."),
        ("https://vault.example:8200", "../sys/health"),
        ("https://vault.example:8200", "kv/../../sys/health"),
        ("https://vault.example:8200", "..\\sys\\health"),
        ("https://vault.example:8200", "%2e%2e/sys/health"),
        ("https://vault.example:8200", "kv/data/x/../../../.."),
        ("https://gw.example/vault", "../../other-service/token-sink"),
        ("https://gw.example/vault", "../v2/kv/data/x"),
        // Encoded separators could be decoded by a proxy before dot-segment merging.
        (
            "https://gw.example/vault",
            "..%2f..%2fother-service/token-sink",
        ),
        ("https://vault.example:8200", "%2e%2e%2fsys/health"),
        ("https://vault.example:8200", "..%5csys"),
        (
            "https://vault.example:8200",
            "kv/data/x%2F..%2F..%2F..%2Fsys",
        ),
        ("https://vault.example:8200", "kv/data/x%5C..?version=2"),
    ] {
        let err = url_of(addr, path).expect_err(path);
        refused(&err, R_INVALID);
        assert!(err.text().contains("/v1/"), "{}", err.text());
    }
    for (path, want) in [
        ("kv/data/x/../y", "https://gw.example/vault/v1/kv/data/y"),
        ("../v1/kv/data/y", "https://gw.example/vault/v1/kv/data/y"),
        ("kv/data/a..b", "https://gw.example/vault/v1/kv/data/a..b"),
        // Encoded separators in the query string are allowed.
        (
            "kv/data/x?q=%2F",
            "https://gw.example/vault/v1/kv/data/x?q=%2F",
        ),
    ] {
        assert_eq!(url_of("https://gw.example/vault", path).unwrap(), want);
    }
}

#[test]
fn a_bare_api_root_path_is_refused_before_any_request() {
    for addr in ["https://vault.example:8200", "https://gw.example/vault"] {
        for path in [
            "",
            "/",
            "///",
            ".",
            "./",
            "./.",
            "a/..",
            "\\",
            "?list=true",
            "/?version=2",
            "./?list=true",
            "../v1/",
        ] {
            let err = url_of(addr, path).expect_err(path);
            refused(&err, R_INVALID);
            assert!(err.text().contains("/v1/"), "{}", err.text());
        }
    }
}

#[test]
fn an_addr_path_prefix_is_kept() {
    assert_eq!(
        url_of("https://gw.example/vault", "kv/data/x").unwrap(),
        "https://gw.example/vault/v1/kv/data/x"
    );
}

#[test]
fn addr_userinfo_is_refused_and_never_echoed() {
    for addr in [
        "https://user:hunter2@vault.example:8200",
        "https://user:hunter2@:8200?x",
    ] {
        let bag = format!(r#"{{"addr":"{addr}","token":{{"$secret":1}}}}"#);
        let err = migrate::read(bag.as_bytes()).err().unwrap();
        assert!(err.contains("`addr`"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
        assert!(!err.contains("vault.example"), "{err}");
    }
    assert!(reference::addr_refusal("https://vault.example:8200").is_none());
    assert!(reference::addr_refusal("https://vault.example/a@b").is_some());
    // `?` and `#` end the authority as `/` does: an `@` after them is ambiguous, not a userinfo.
    for addr in [
        "https://canary/en@vault.example:8200",
        "https://canary?x@vault.example:8200",
        "https://canary#x@vault.example:8200",
    ] {
        let why = reference::addr_refusal(addr).unwrap_or_else(|| panic!("{addr}"));
        assert!(why.contains("ambiguous"), "{addr}: {why}");
    }
}

#[test]
fn only_a_server_url_is_an_addr() {
    for good in [
        "https://vault.internal:8200",
        "http://127.0.0.1:8200/",
        "https://gw.example/vault",
    ] {
        assert!(is_a_server_url(&base(good)), "{good}");
    }
    for bad in [
        "",
        "vault.internal:8200",
        "ftp://vault.internal",
        "https://",
        "https://vault.internal?x=1",
        "https://vault.internal#frag",
        "/v1/secret",
        // `http::Uri` accepts these hosts; `url::Url` rejects them.
        "https://10.0.0.256:8200",
        "https://vault.1:8200",
    ] {
        assert!(!is_a_server_url(&base(bad)), "{bad:?}");
    }
}

#[test]
fn a_string_field_is_the_material_and_a_non_string_is_its_json_text() {
    assert_eq!(
        ok(200, &kv2(r#"{"api_key":"sk-live"}"#)).unwrap(),
        b"sk-live"
    );
    assert_eq!(
        ok(200, &kv2(r#"{"api_key":"a\"bé\n"}"#)).unwrap(),
        "a\"bé\n".as_bytes()
    );
    assert_eq!(ok(200, &kv2(r#"{"api_key": 12345}"#)).unwrap(), b"12345");
    assert_eq!(ok(200, &kv2(r#"{"api_key": -7}"#)).unwrap(), b"-7");
    assert_eq!(ok(200, &kv2(r#"{"api_key": true}"#)).unwrap(), b"true");
    assert_eq!(
        ok(200, &kv2(r#"{"api_key": {"a": [1, 2, "x y"], "b": null}}"#)).unwrap(),
        br#"{"a":[1,2,"x y"],"b":null}"#
    );
    assert_eq!(
        ok(
            200,
            &kv2(r#"{"other":"ignored","api_key":"sk","more":{"deep":[1]}}"#)
        )
        .unwrap(),
        b"sk"
    );
}

#[test]
fn an_empty_or_null_field_is_refused_never_resolved_empty() {
    refused(&ok(200, &kv2(r#"{"api_key":""}"#)).unwrap_err(), R_INVALID);
    let null = ok(200, &kv2(r#"{"api_key":null}"#)).unwrap_err();
    refused(&null, R_INVALID);
    assert!(null.text().contains("null"));
}

#[test]
fn a_missing_field_is_not_found_and_a_non_kv2_body_is_invalid() {
    refused(&ok(200, &kv2(r#"{"other":"x"}"#)).unwrap_err(), R_NOT_FOUND);
    for body in [
        r#"{"data":{"api_key":"x"}}"#,
        r#"{"auth":{}}"#,
        r#"{"data":{"data":[1,2]}}"#,
        r#"{"data":{"data":"s"}}"#,
        r#"{"data":[]}"#,
        r#"[]"#,
    ] {
        refused(&ok(200, body).unwrap_err(), R_INVALID);
    }
    failed(&ok(200, "<html>nope</html>").unwrap_err(), F_PROTOCOL);
    failed(&ok(200, "").unwrap_err(), F_PROTOCOL);
}

#[test]
fn a_member_after_data_data_closes_is_never_the_field() {
    let metadata = br#"{"data":{"data":{"other":"x"},"metadata":{"version":3}}}"#;
    let err = judge("p", "version", URL, 200, None, metadata, |_| ()).unwrap_err();
    refused(&err, R_NOT_FOUND);
    let sibling = r#"{"data":{},"x":{"data":{"api_key":"v"}}}"#;
    refused(&ok(200, sibling).unwrap_err(), R_INVALID);
}

#[test]
fn a_raw_control_byte_in_any_string_is_not_json() {
    for control in [0x00_u8, b'\n', 0x1f] {
        for (head, tail) in [
            (r#"{"data":{"data":{"api_key":"sk"#, r#"x"}}}"#),
            (r#"{"data":{"data":{"other":"a"#, r#"b","api_key":"sk"}}}"#),
        ] {
            let body = [head.as_bytes(), &[control], tail.as_bytes()].concat();
            let err = ok_bytes(200, &body).expect_err(head);
            failed(&err, F_PROTOCOL);
            assert!(err.text().contains("control character"), "{}", err.text());
        }
    }
}

#[test]
fn a_field_name_is_matched_through_every_simple_escape() {
    for (escape, decoded) in [
        (r#"\""#, '"'),
        (r"\\", '\\'),
        (r"\/", '/'),
        (r"\b", '\u{8}'),
        (r"\f", '\u{c}'),
        (r"\n", '\n'),
        (r"\r", '\r'),
        (r"\t", '\t'),
    ] {
        let body = kv2(&format!(r#"{{"DOMAIN{escape}user":"sk"}}"#));
        let field = format!("DOMAIN{decoded}user");
        let got = judge("p", &field, URL, 200, None, body.as_bytes(), <[u8]>::to_vec);
        assert_eq!(got.expect(escape), b"sk", "{escape}");
    }
}

#[test]
fn the_stack_is_wiped_after_the_parse_and_the_value_is_taken() {
    let body = kv2(r#"{"api_key":"sk"}"#);
    let before = stack_wipes();
    let bytes_before = crate::judge::stack_wiped_bytes();
    let taking = judge("p", "api_key", URL, 200, None, body.as_bytes(), |_| {
        stack_wipes()
    })
    .unwrap();
    assert_eq!(taking, before, "no wipe before the value is taken");
    assert_eq!(stack_wipes(), before + 1);
    assert_eq!(
        crate::judge::stack_wiped_bytes() - bytes_before,
        84 * 1024,
        "wipe_stack must zero 84 KiB (21 x 4 KiB frames)"
    );
    failed(&ok(200, "{").unwrap_err(), F_PROTOCOL);
    assert_eq!(stack_wipes(), before + 2, "a refused parse wipes too");
    assert_eq!(
        crate::judge::stack_wiped_bytes() - bytes_before,
        2 * 84 * 1024,
        "a refused parse must zero 84 KiB too"
    );
}

#[test]
fn each_status_class_has_its_code_and_states_only_the_backends_facts() {
    refused(&ok(404, "").unwrap_err(), R_NOT_FOUND);
    refused(&ok(403, "").unwrap_err(), R_DENIED);
    refused(&ok(401, "").unwrap_err(), R_DENIED);

    let busy = judge("p", "f", URL, 429, Some(7), b"", |_| ()).unwrap_err();
    failed(&busy, F_BUSY);
    let facts: Vec<_> = busy.facts().collect();
    assert!(facts.contains(&(FACT_BACKEND_STATUS, 429)), "{facts:?}");
    assert!(facts.contains(&(FACT_RETRY_AFTER_S, 7)), "{facts:?}");
    let no_hint = judge("p", "f", URL, 429, None, b"", |_| ()).unwrap_err();
    assert!(no_hint.facts().all(|(k, _)| k != FACT_RETRY_AFTER_S));

    for status in [500u16, 502, 503, 599] {
        let e = ok(status, "").unwrap_err();
        failed(&e, F_UPSTREAM);
        assert!(e
            .facts()
            .any(|f| f == (FACT_BACKEND_STATUS, u64::from(status))));
    }
    let redirect = ok(307, "").unwrap_err();
    failed(&redirect, F_INTERNAL);
    assert!(
        redirect.text().contains("not followed"),
        "{}",
        redirect.text()
    );
    failed(&ok(418, "").unwrap_err(), F_UPSTREAM);
    failed(&ok(100, "").unwrap_err(), F_UPSTREAM);

    let partial = ok(206, r#"{"data":{"data":{"api_key":"sk-live"}}}"#).unwrap_err();
    failed(&partial, F_PROTOCOL);
    assert!(partial.facts().any(|f| f == (FACT_BACKEND_STATUS, 206)));
    let readme = include_str!("../../README.md");
    assert!(readme
        .lines()
        .any(|row| row.starts_with("| 206 ") && row.contains("F_PROTOCOL")));
}

#[test]
fn the_status_text_is_the_http_crates_rendering() {
    assert!(ok(404, "").unwrap_err().text().contains("404 from"));
    assert!(ok(503, "")
        .unwrap_err()
        .text()
        .contains("503 Service Unavailable"));
    assert!(ok(300, "")
        .unwrap_err()
        .text()
        .contains("300 Multiple Choices"));
}

#[test]
fn the_body_cap_refuses_over_and_accepts_at_the_cap() {
    let head = r#"{"data":{"data":{"api_key":""#;
    let tail = r#""}}}"#;
    let fill = MAX_RESPONSE_BYTES - head.len() - tail.len();
    let at = format!("{head}{}{tail}", "a".repeat(fill));
    assert_eq!(at.len(), MAX_RESPONSE_BYTES);
    assert_eq!(ok(200, &at).unwrap().len(), fill);
    let over = format!("{head}{}{tail}", "a".repeat(fill + 1));
    failed(&ok(200, &over).unwrap_err(), F_LIMIT);
    // 404/403/429/5xx take precedence over the body cap; cap takes precedence over 3xx and other codes.
    let big = "x".repeat(MAX_RESPONSE_BYTES + 1);
    refused(&ok(404, &big).unwrap_err(), R_NOT_FOUND);
    refused(&ok(403, &big).unwrap_err(), R_DENIED);
    failed(&ok(503, &big).unwrap_err(), F_UPSTREAM);
    failed(&ok(429, &big).unwrap_err(), F_BUSY);
    failed(&ok(307, &big).unwrap_err(), F_LIMIT);
    failed(&ok(418, &big).unwrap_err(), F_LIMIT);
}

#[test]
fn a_need_that_did_not_answer_keeps_its_class_and_names_what_failed() {
    use busbar_plugin_sdk::fail::{
        failed::{F_TIMEOUT, F_UNAVAILABLE},
        refused::R_CONFIG,
    };
    use busbar_plugin_sdk::need::need::NeedErr;

    refused(&crate::transport_fail(URL, NeedErr::Denied), R_DENIED);
    failed(&crate::transport_fail(URL, NeedErr::Timeout), F_TIMEOUT);
    let limit = crate::transport_fail(URL, NeedErr::Limit);
    failed(&limit, F_LIMIT);
    assert!(limit.text().contains(URL), "{}", limit.text());
    // The host's limit covers the headers too, so a reply can hit it with its body within the body cap.
    assert!(
        limit.text().contains("(body and headers)"),
        "{}",
        limit.text()
    );
    assert!(
        !limit.text().contains(&MAX_RESPONSE_BYTES.to_string()),
        "{}",
        limit.text()
    );
    for error in [NeedErr::Unavailable, NeedErr::Closed, NeedErr::Tls] {
        let f = crate::transport_fail(URL, error);
        failed(&f, F_UNAVAILABLE);
        assert!(f.text().contains(URL), "{}", f.text());
    }
    refused(&crate::token_fail(NeedErr::Absent), R_CONFIG);
    refused(&crate::token_fail(NeedErr::Denied), R_DENIED);
    failed(&crate::token_fail(NeedErr::Timeout), F_TIMEOUT);
    for error in [NeedErr::Unavailable, NeedErr::Closed, NeedErr::Tls] {
        let f = crate::token_fail(error);
        failed(&f, F_UNAVAILABLE);
        assert!(f.text().contains("`token`"), "{}", f.text());
        assert!(!f.text().contains("request to Vault"), "{}", f.text());
    }
}

#[test]
fn only_token_material_that_can_be_a_header_is_sent() {
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    for good in [&b"s.live-token"[..], b"a\tb", b"~", b"\x80\xff"] {
        assert!(crate::sendable(good).is_ok(), "{good:?}");
    }
    for bad in [
        &b""[..],
        b"s.tok\r\nX-Other: 1",
        b"s.tok\n",
        b"s.\0tok",
        b"\x1f",
        b"s.tok\x7f",
    ] {
        let e = crate::sendable(bad).unwrap_err();
        refused(&e, R_CONFIG);
        assert!(e.text().contains("`token`"), "{}", e.text());
        assert!(!e.text().contains("s.tok"), "{}", e.text());
    }
}

#[test]
fn no_text_of_the_reply_or_the_token_reaches_a_refusal() {
    const CANARY: &str = "canary-9f3a-do-not-print";
    let body = format!(r#"{{"errors":["{CANARY}"],"data":{{"data":{{"{CANARY}":"{CANARY}"}}}}}}"#);
    let mut texts = Vec::new();
    for status in [301u16, 401, 403, 404, 418, 429, 500, 503] {
        texts.push(ok(status, &body).unwrap_err().text().to_owned());
    }
    texts.push(ok(200, &body).unwrap_err().text().to_owned());
    texts.push(
        ok(200, &kv2(&format!(r#"{{"{CANARY}x":"v"}}"#)))
            .unwrap_err()
            .text()
            .to_owned(),
    );
    for t in texts {
        assert!(!t.contains(CANARY), "{t}");
    }
}

const CURRENT: &str = r#"{"addr":"https://vault.example:8200","token":{"$secret":1}}"#;

#[test]
fn a_current_bag_answers_nothing_to_write() {
    let read = migrate::read(CURRENT.as_bytes()).unwrap();
    assert!(read.settled.is_none());
    assert_eq!(read.base, "https://vault.example:8200");
    assert!(matches!(read.token, TokenSource::Handle(h) if h.0 == 1));
    assert_eq!(read.trust, busbar_plugin_sdk::need::TrustHandle::NONE);
    for with_ca in [
        r#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":{"$trust":3}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":{"$trust":65535}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":null}"#,
    ] {
        assert!(migrate::read(with_ca.as_bytes()).unwrap().settled.is_none());
    }
    let ca = migrate::read(
        br#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":{"$trust":3}}"#,
    )
    .unwrap();
    assert_eq!(ca.trust.0, 3);
}

fn parsed(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn timeout_secs_leaves_the_bag_for_limits_timeout_ms() {
    let read =
        migrate::read(br#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":10}"#)
            .unwrap();
    let settled = read.settled.expect("an older bag converts");
    assert_eq!(
        parsed(&settled.config),
        serde_json::json!({"addr":"https://v:8200","token":{"$secret":1}})
    );
    assert_eq!(settled.core_cfg.len(), 1);
    assert_eq!(settled.core_cfg[0].0, CoreSection::Limits);
    assert_eq!(
        parsed(&settled.core_cfg[0].1),
        serde_json::json!({"timeout_ms": 10_000})
    );
    assert!(migrate::read(&settled.config).unwrap().settled.is_none());
}

#[test]
fn a_timeout_past_cores_ceiling_is_capped_and_zero_is_refused() {
    for secs in ["601", "18446744073709551615"] {
        let bag =
            format!(r#"{{"addr":"https://v:8200","token":{{"$secret":1}},"timeout_secs":{secs}}}"#);
        let settled = migrate::read(bag.as_bytes()).unwrap().settled.unwrap();
        assert_eq!(
            parsed(&settled.core_cfg[0].1),
            serde_json::json!({"timeout_ms": 600_000})
        );
    }
    let err = migrate::read(br#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":0}"#)
        .err()
        .unwrap();
    assert!(err.contains("timeout_secs"), "{err}");
    for bad in ["1.5", "1e3", "-1", "\"10\"", "null"] {
        let bag =
            format!(r#"{{"addr":"https://v:8200","token":{{"$secret":1}},"timeout_secs":{bad}}}"#);
        assert!(migrate::read(bag.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn a_literal_token_is_left_in_place_and_lifted_by_pointer() {
    const LITERAL: &str = "s.1.5.5-inline-literal";
    let bag = format!(r#"{{"addr":"https://v:8200","token":"{LITERAL}"}}"#);
    let read = migrate::read(bag.as_bytes()).unwrap();
    let settled = read.settled.expect("a literal is lifted");
    assert_eq!(
        parsed(&settled.config),
        serde_json::json!({"addr":"https://v:8200","token":LITERAL}),
        "the literal stays at its slot for core to lift"
    );
    assert_eq!(settled.core_cfg.len(), 1);
    assert_eq!(settled.core_cfg[0].0, CoreSection::Lift);
    assert_eq!(settled.core_cfg[0].1, br#""/token""#);
    assert!(!String::from_utf8_lossy(&settled.core_cfg[0].1).contains(LITERAL));
    assert!(matches!(&read.token, TokenSource::Literal(s) if s.as_slice() == LITERAL.as_bytes()));
}

#[test]
fn the_whole_1_5_5_bag_converts_in_one_answer() {
    let read = migrate::read(
        br#"{"addr":"https://v:8200","token":"s.x","ca_cert_pem":{"$trust":1},"timeout_secs":3}"#,
    )
    .unwrap();
    let settled = read.settled.unwrap();
    assert_eq!(
        parsed(&settled.config),
        serde_json::json!({"addr":"https://v:8200","token":"s.x","ca_cert_pem":{"$trust":1}})
    );
    let sections: Vec<CoreSection> = settled.core_cfg.iter().map(|c| c.0).collect();
    assert_eq!(sections, [CoreSection::Limits, CoreSection::Lift]);
}

#[test]
fn a_bag_that_could_never_serve_is_refused_naming_the_key() {
    // Plugin-authored refusals name the key; guarded parser errors expose only class and position.
    for (bag, key) in [
        ("", Some("none provided")),
        ("  \n", Some("none provided")),
        ("[]", None),
        ("{}", Some("`addr` and `token`")),
        (r#"{"token":{"$secret":1}}"#, Some("`addr`")),
        (r#"{"addr":"https://v:8200"}"#, Some("`token`")),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":0}}"#,
            Some("`token.$secret`"),
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":65536}}"#,
            Some("`token.$secret`"),
        ),
        (r#"{"addr":7,"token":{"$secret":1}}"#, None),
        (
            r#"{"addr":"ftp://v","token":{"$secret":1}}"#,
            Some("`addr`"),
        ),
        (
            r#"{"addr":"https://v:8200?x=1","token":{"$secret":1}}"#,
            Some("`addr`"),
        ),
        (r#"{"addr":"https://v:8200","token":""}"#, Some("`token`")),
        (
            r#"{"addr":"https://v:8200","token":"hvs.abc\n"}"#,
            Some("`token`"),
        ),
        (
            r#"{"addr":"https://v:8200","token":"hvs.\r\nX-Other: 1"}"#,
            Some("`token`"),
        ),
        (
            r#"{"addr":"https://v:8200","token":"hvs.\u0000abc"}"#,
            Some("`token`"),
        ),
        (
            r#"{"addr":"https://v:8200","token":"hvs.abc\u007f"}"#,
            Some("`token`"),
        ),
        (r#"{"addr":"https://v:8200","token":17}"#, None),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"extra":1}"#,
            None,
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":"-----BEGIN"}"#,
            None,
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":[3]}"#,
            None,
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":{"$trust":0}}"#,
            Some("$trust"),
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":{"$trust":65536}}"#,
            Some("$trust"),
        ),
        (
            r#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":"10"}"#,
            None,
        ),
    ] {
        let err = migrate::read(bag.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("{bag}"));
        assert!(err.contains("hashicorp-vault"), "{err}");
        match key {
            Some(key) => assert!(err.contains(key), "{bag}: {err}"),
            None => assert!(err.contains(" at line "), "{bag}: {err}"),
        }
        assert!(
            !err.contains("BEGIN") && !err.contains("v:8200") && !err.contains("hvs."),
            "{bag}: {err}"
        );
    }
    // HTAB is allowed in HTTP header field values (RFC 9110).
    let tab = migrate::read(br#"{"addr":"https://v:8200","token":"hvs.a\tb"}"#).unwrap();
    assert!(matches!(&tab.token, TokenSource::Literal(s) if s.as_slice() == b"hvs.a\tb"));
}

fn schema(text: &str) -> jsonschema::Validator {
    jsonschema::validator_for(&serde_json::from_str(text).unwrap()).unwrap()
}

#[test]
fn the_settings_schema_accepts_what_read_accepts_and_refuses_what_it_refuses() {
    let v = schema(include_str!("settings.schema.json"));
    for good in [
        CURRENT,
        r#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":{"$trust":3}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":2},"ca_cert_pem":null}"#,
        r#"{"addr":"https://v:8200","token":"s.literal","timeout_secs":10}"#,
        r#"{"addr":"https://v:8200","token":"s.literal","timeout_secs":18446744073709551615}"#,
        r#"{"addr":"https://v:8200","token":"s.lit\teral"}"#,
    ] {
        assert!(v.is_valid(&parsed(good.as_bytes())), "{good}");
        assert!(migrate::read(good.as_bytes()).is_ok(), "{good}");
    }
    for bad in [
        r#"{}"#,
        r#"{"addr":"https://v:8200"}"#,
        r#"{"addr":" ","token":{"$secret":1}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":0}}"#,
        r#"{"addr":"https://v:8200","token":{"env":"X"}}"#,
        r#"{"addr":"https://v:8200","token":"s.literal\n"}"#,
        r#"{"addr":"https://v:8200","token":"s.\u007fliteral"}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":"PEM"}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":{"$trust":0}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"ca_cert_pem":{"$trust":65536}}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":0}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":1.5}"#,
        r#"{"addr":"https://v:8200","token":"s.literal","timeout_secs":18446744073709551616}"#,
        r#"{"addr":"https://v:8200","token":{"$secret":1},"extra":1}"#,
    ] {
        assert!(!v.is_valid(&parsed(bad.as_bytes())), "{bad}");
        assert!(migrate::read(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn the_reference_schema_accepts_what_parse_accepts_on_path_and_field() {
    let v = schema(include_str!("reference.schema.json"));
    for good in [
        br##"{"path":"kv/data/openai#api_key"}"##.as_slice(),
        br#"{"path":"kv/data/openai","field":"api_key"}"#,
    ] {
        assert!(v.is_valid(&parsed(good)));
        assert!(reference::parse(good).is_ok());
    }
    for bad in [
        &br#"{}"#[..],
        br#"{"field":"x"}"#,
        br#"{"path":" "}"#,
        br#"{"path":"p","field":" "}"#,
        br#"{"path":"p","field":1}"#,
        br##"{"path":"p#f","field":null}"##,
        br#"{"path":"p#f","other":"x"}"#,
    ] {
        assert!(!v.is_valid(&parsed(bad)));
        assert!(reference::parse(bad).is_err());
    }
}

#[test]
fn a_parse_error_never_quotes_the_body_the_bag_or_the_reference() {
    const CANARY: &str = "CANARY-s3cret-value-xyz";
    let broken_body = format!(r#"{{"data":{{"data":{{"api_key":"{CANARY}" oops"#);
    let e = ok(200, &broken_body).unwrap_err();
    failed(&e, F_PROTOCOL);
    assert!(!e.text().contains(CANARY), "{}", e.text());

    for bag in [
        format!(r#"{{"addr":"https://v:8200","token":"{CANARY}","timeout_secs":"{CANARY}"}}"#),
        format!(r#"{{"addr":"https://v:8200","token":"{CANARY}" oops"#),
    ] {
        let err = migrate::read(bag.as_bytes()).err().unwrap();
        assert!(!err.contains(CANARY), "{err}");
    }
    let e = reference::parse(format!(r#"{{"path":"{CANARY}","field":"{CANARY}" oops"#).as_bytes())
        .unwrap_err();
    assert!(!e.text().contains(CANARY), "{}", e.text());
    let e = reference::parse(format!(r#""{CANARY}""#).as_bytes()).unwrap_err();
    refused(&e, R_INVALID);
    assert!(!e.text().contains(CANARY), "{}", e.text());
}

#[test]
fn a_positive_lease_duration_is_the_lease_in_seconds() {
    let body = r#"{"request_id":"r","lease_id":"database/creds/app/abc","renewable":true,"lease_duration":3600,"data":{"data":{"api_key":"sk-live"}}}"#;
    assert_eq!(lease_s(body.as_bytes()), Some(3600));
    assert_eq!(ok(200, body).unwrap(), b"sk-live");
}

#[test]
fn a_kv2_read_states_no_lease() {
    let body = r#"{"lease_id":"","renewable":false,"lease_duration":0,"data":{"data":{"api_key":"sk-live"}}}"#;
    assert_eq!(lease_s(body.as_bytes()), None);
    assert_eq!(lease_s(kv2(r#"{"api_key":"sk-live"}"#).as_bytes()), None);
}

#[test]
fn a_lease_that_is_not_a_positive_whole_number_is_no_lease() {
    for stated in [
        "-1",
        "1.5",
        "1e3",
        "\"3600\"",
        "null",
        "true",
        "[3600]",
        "{\"s\":3600}",
        "18446744073709551616",
    ] {
        let body = format!(r#"{{"lease_duration":{stated},"data":{{"data":{{"k":"v"}}}}}}"#);
        assert_eq!(lease_s(body.as_bytes()), None, "{stated}");
    }
    let body = r#"{"lease_duration":18446744073709551615,"data":{"data":{"k":"v"}}}"#;
    assert_eq!(lease_s(body.as_bytes()), Some(u64::MAX));
}

#[test]
fn a_nested_lease_duration_is_not_the_reads_lease() {
    let body = r#"{"data":{"lease_duration":60,"data":{"lease_duration":"120","k":"v"}}}"#;
    assert_eq!(lease_s(body.as_bytes()), None);
}

#[test]
fn judge_with_lease_collects_field_and_lease_in_one_pass() {
    for body in [
        r#"{"lease_duration":3600,"data":{"data":{"api_key":"sk-live"}}}"#,
        r#"{"data":{"data":{"api_key":"sk-live"}},"lease_dur\u0061tion":3600}"#,
    ] {
        let got = judge_lease(body.as_bytes()).expect("resolved with lease");
        assert_eq!(got, (b"sk-live".to_vec(), Some(3600)), "{body}");
    }
    let broken = br#"{"data":{"data":{"api_key":"CANARY-secret" oops"#;
    let err = judge_lease(broken).expect_err("broken json");
    failed(&err, F_PROTOCOL);
    assert!(err.text().contains(" at line 1 column "), "{}", err.text());
    assert!(!err.text().contains("CANARY-secret"), "{}", err.text());
}

#[test]
fn a_retry_after_header_is_the_hint_in_seconds_by_any_case_and_trimmed() {
    let headers: [(&str, &[u8]); 2] = [("X-Other", b"1"), ("Retry-After", b"\t 7 \t")];
    assert_eq!(crate::retry_after_s(&headers), Some(7));
    let lower: [(&str, &[u8]); 1] = [("retry-after", b"30")];
    assert_eq!(crate::retry_after_s(&lower), Some(30));
    for bad in [
        &b"soon"[..],
        b"+7",
        b"-1",
        b"1.5",
        b"\n7\n",
        b" 7\r",
        b"99999999999999999999999",
        b"",
        b"\xff",
    ] {
        let headers: [(&str, &[u8]); 1] = [("Retry-After", bad)];
        assert_eq!(crate::retry_after_s(&headers), None, "{bad:?}");
    }
    let none: [(&str, &[u8]); 0] = [];
    assert_eq!(crate::retry_after_s(&none), None);
}

#[test]
fn invalid_utf8_in_first_json_value_is_rejected_while_trailing_bytes_are_ignored() {
    let bad_bodies: &[&[u8]] = &[
        b"{\"data\":{\"data\":{\"api_key\":{\"k\":\"\xff\"}}}}",
        b"{\"data\":{\"data\":{\"api_key\":[\"\xff\"]}}}",
        b"{\"data\":{\"data\":{\"other\":\"\xff\",\"api_key\":\"sk-live\"}}}",
        b"{\"data\":{\"data\":{\"api_key\":\"\xff\"}}}",
    ];
    for body in bad_bodies {
        let err = ok_bytes(200, body)
            .expect_err("invalid UTF-8 inside the first JSON value must be rejected");
        failed(&err, F_PROTOCOL);
        assert!(err.text().contains(" at line 1 column "), "{}", err.text());
    }

    // Trailing bytes after the first complete JSON value remain ignored, even if non-UTF-8.
    let trailing = b"{\"data\":{\"data\":{\"api_key\":\"sk-live\"}}} \xff";
    let got = ok_bytes(200, trailing).expect("trailing bytes are ignored");
    assert_eq!(got, b"sk-live");
}

#[test]
fn malformed_unicode_escape_in_selected_secret_never_leaks_secret_bytes() {
    for body in [
        br#"{"data":{"data":{"api_key":"CANARY-secret-prefix-\uZZZZ-suffix"}}}"#.as_slice(),
        br#"{"data":{"data":{"api_key":"CANARY-secret-prefix-\ud800-suffix"}}}"#.as_slice(),
        br#"{"data":{"data":{"api_key":["CANARY-\uZZZZ"]}}}"#.as_slice(),
        br#"{"data":{"data":{"api_key":{ "CANARY-\uZZZZ": 1 }}}}"#.as_slice(),
        br#"{"data":{"data":{"api_key":[{"CANARY":"\ud800\u0061"}]}}}"#.as_slice(),
        br#"{"data":{"data":{"api_key":{"CANARY":["\udc00"]}}}}"#.as_slice(),
    ] {
        let err = judge_lease(body).expect_err("malformed unicode escape must fail");
        failed(&err, F_PROTOCOL);
        assert!(err.text().contains("is not valid JSON"), "{}", err.text());
        assert!(!err.text().contains("CANARY"), "{}", err.text());
        assert!(!err.text().contains("uZZZZ"), "{}", err.text());
        assert!(!err.text().contains("ud800"), "{}", err.text());
        assert!(!err.text().contains("suffix"), "{}", err.text());
    }
}
