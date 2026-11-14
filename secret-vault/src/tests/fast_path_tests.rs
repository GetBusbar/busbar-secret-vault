// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolve path's two shortcuts answer exactly what the general path answers: the borrowed
//! reference read against the SDK map and [`reference_of`], and the plain request target
//! against the `url` crate's parse of the request URL.

use super::*;
use busbar_contract::abi::sdk::secret::settings_of;

/// A reference's outcome, owned, so the two paths compare by value.
fn owned(r: SecretResult<(&str, &str)>) -> Result<(String, String), (String, String)> {
    r.map(|(p, f)| (p.to_owned(), f.to_owned()))
        .map_err(|e| (format!("{:?}", e.kind), e.message))
}

/// The general path: the SDK's map, then [`reference_of`] (a map refusal stays the map's).
fn general(bytes: &[u8]) -> Result<(String, String), (String, String)> {
    match settings_of(bytes) {
        Ok(map) => owned(reference_of(&map)),
        Err(e) => Err((format!("{:?}", e.kind), e.message)),
    }
}

#[test]
fn the_borrowed_reference_answers_what_the_map_path_answers() {
    let corpus: &[&[u8]] = &[
        br#"{"path":"kv/data/openai#api_key"}"#,
        br#"{"path":"kv/data/openai","field":"api_key"}"#,
        br#"{"field":"api_key","path":"kv/data/openai"}"#,
        br#"{"path":"kv/data/weird#name","field":"real"}"#,
        br#"{"path":"kv/data/x#a#b"}"#,
        br#"{"path":"kv/data/x#"}"#,
        br##"{"path":"#k"}"##,
        br#"{"path":"   #k"}"#,
        br#"{"path":"  "}"#,
        br#"{"path":""}"#,
        br#"{"path":"kv/data/x"}"#,
        br#"{"path":"kv/data/x# "}"#,
        br#"{"path":"kv/data/x","field":""}"#,
        br#"{"path":"kv/data/x","field":"  "}"#,
        br#"{"path":"kv/data/x","field":7}"#,
        br#"{"path":"kv/data/x","field":null}"#,
        br#"{"path":7}"#,
        br#"{"path":null}"#,
        br#"{"field":"k"}"#,
        br#"{}"#,
        b"",
        b"   ",
        b"[1]",
        b"\"kv\"",
        b"null",
        br#"{"path":"a#k","fields":"k"}"#,
        br#"{"path":"a#k","other":1}"#,
        br#"{"path":"a#x","path":"b#y"}"#,
        br#"{"path":1,"path":"b#y"}"#,
        br#"{"path":"b#y","path":1}"#,
        br#"{"field":"f","field":"g","path":"p"}"#,
        br#"{"path":"kv/data/x#k"}"#,
        br#"{"path":"kv/data/x#k"}"#,
        br#"{"path":"kv\/data\/x#k\n"}"#,
        br#"{"path":"kv/data/x#k\u0000"}"#,
        br#"{"path":"kv/data/x#k\ud800"}"#,
        b"{\"path\":\"kv/data/x#\xff\"}",
        br#"{"path":"kv/data/x#k"} trailing"#,
        br#"{"path":"kv/data/x#k"}  "#,
        br#" {"path":"kv/data/x#k"}"#,
        br#"{"path":"kv/data/x#k",}"#,
        br#"{"path":"kv/data/x#k""#,
        br#"{"path":"kv/data/x#k","field":1e400}"#,
        br#"{"path":"kv/data/x#k","x":1e400}"#,
        br#"{"path":"kv/data/x#k","field":{"a":1}}"#,
        br#"{"path":["kv"]}"#,
        "{\"path\":\"kv/données/x#clé\"}".as_bytes(),
        "{\"path\":\"kv/x\",\"field\":\"🔑\"}".as_bytes(),
        b"{\"path\n\":\"kv/x#k\"}",
    ];
    for bytes in corpus {
        let general = general(bytes);
        let fast = borrowed_reference(bytes).map(|(p, f)| owned(split_reference(&p, f.as_deref())));
        if let Some(fast) = fast {
            assert_eq!(fast, general, "{:?}", String::from_utf8_lossy(bytes));
        }
    }
    // The shapes the shortcut exists for take it.
    for bytes in [
        &br#"{"path":"kv/data/openai#api_key"}"#[..],
        br#"{"path":"kv/data/openai","field":"api_key"}"#,
        br#"{"path":"kv/data/x#k"}"#,
    ] {
        assert!(borrowed_reference(bytes).is_some());
    }
    assert!(matches!(
        borrowed_reference(br#"{"path":"kv/data/openai#api_key"}"#),
        Some((Cow::Borrowed(_), None))
    ));
}

#[test]
fn a_plain_target_is_the_url_parse_target() {
    let addrs = [
        "https://vault.internal:8200",
        "http://v:8200",
        "https://VAULT.Internal:443",
        "http://v:80",
        "https://v/prefix",
        "https://v/prefix/",
        "https://v/a/b/..",
        "https://v/a/./b",
        "https://v/%7euser",
        "https://v/sp ace",
        "https://v\\pre",
        "https://user:pw@v:8200/p",
        "https://[::1]:8200",
        "http://10.0.0.1",
    ];
    let mut paths: Vec<String> = [
        "",
        "/",
        "//",
        "kv/data/openai",
        "/kv/data/openai",
        "//kv/data/x",
        "kv//data/x",
        "kv/data/x/",
        "kv/./x",
        "kv/../x",
        "../../x",
        ".",
        "..",
        "...",
        "kv/.../x",
        "kv/.x",
        "kv/x.",
        "kv/.",
        "kv/..",
        "a~b-c_d.e",
        "KV/Data/X",
        "kv/data/x?version=2",
        "kv/x#f",
        "kv/%2e%2e/x",
        "kv/%41",
        "kv\\data",
        "kv/da\tta",
        "kv/da\nta",
        "kv/d ata",
        "kv/dé",
        "kv/a:b",
        "kv/a@b",
        "kv/a;b",
        "kv/a=b",
        "kv/{x}",
        "kv/\"x\"",
        "kv/<x>",
        "kv/`x`",
    ]
    .iter()
    .map(|p| (*p).to_owned())
    .collect();
    // Every path of up to four bytes over an alphabet of the plain bytes and their neighbours.
    let alphabet = *b"a./~-%?#\\ ";
    let mut stack = vec![Vec::new()];
    while let Some(p) = stack.pop() {
        paths.push(String::from_utf8(p.clone()).unwrap());
        if p.len() < 4 {
            for b in alphabet {
                let mut next = p.clone();
                next.push(b);
                stack.push(next);
            }
        }
    }
    let mut plain = 0usize;
    for addr in addrs {
        let s = format!(
            r#"{{"addr":{},"token":{{"env":"T"}}}}"#,
            serde_json::json!(addr)
        );
        let Ok(cfg) = parse_config(s.as_bytes()) else {
            continue;
        };
        let client = VaultClient::new(&cfg, b"tok");
        for path in &paths {
            let expected = parsed_target(&client.url(path)).ok();
            if let Some(fast) = client.plain_target(path) {
                plain += 1;
                assert_eq!(Some(&fast), expected.as_ref(), "{addr:?} {path:?}");
                assert_eq!(fast.capacity(), fast.len());
            }
            assert_eq!(
                client.request(path).ok().map(|r| r.target),
                expected,
                "{addr:?} {path:?}"
            );
        }
    }
    assert!(plain > 1000, "the shortcut was exercised: {plain}");
}

#[test]
fn the_request_url_is_exactly_sized() {
    let cfg = parse_config(br#"{"addr":"https://v:8200/","token":{"env":"T"}}"#).unwrap();
    let url = VaultClient::new(&cfg, b"tok").url("//kv/data/x");
    assert_eq!(url, "https://v:8200/v1/kv/data/x");
    assert_eq!(url.capacity(), url.len());
}
