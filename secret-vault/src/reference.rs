// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parses Vault secret references (`path#field` or `path`+`field`) and builds normalized `{addr}/v1/{path}` URLs.

use std::fmt::{self, Write as _};
use std::marker::PhantomData;

use busbar_plugin_sdk::fail::{failed::F_INTERNAL, refused::R_INVALID, Fail};
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: String,
    #[serde(default, deserialize_with = "stated_field")]
    field: Option<String>,
}

/// Rejects explicit `null` (default `Option` deserialization would treat it as `None`).
fn stated_field<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// Parsed Vault path and field, either explicit or split at the last `#`.
#[derive(Debug)]
pub enum Selection {
    Explicit { path: String, field: String },
    Suffix { path: String, separator: usize },
}

impl Selection {
    pub(crate) fn parts(&self) -> (&str, &str) {
        match self {
            Self::Explicit { path, field } => (path, field),
            Self::Suffix { path, separator } => (&path[..*separator], &path[*separator + 1..]),
        }
    }
}

/// Parses and validates a Vault reference JSON payload; refusal text never echoes values.
pub(crate) fn parse(settings: &[u8]) -> Result<Selection, Fail> {
    let mut decoded = SecureVec::zeroed(settings.len());
    let Object(Reference { path, field }) =
        busbar_plugin_sdk::json::from_slice_borrowed(settings, &mut decoded).map_err(|e| {
            invalid(format!(
                "vault secret reference must be an object naming `path` and optionally a string `field` (nothing \
                 else is accepted): {}",
                plain(&e)
            ))
        })?;
    if path.trim().is_empty() {
        return Err(blank_path());
    }
    if let Some(field) = field {
        if field.trim().is_empty() {
            return Err(invalid(
                "`field` in secret reference settings must not be blank".to_owned(),
            ));
        }
        // `#` starts a URL fragment that is never sent, so a blank prefix before `#` would hit the API root.
        if path.split('#').next().unwrap_or_default().trim().is_empty() {
            return Err(blank_path());
        }
        return Ok(Selection::Explicit { path, field });
    }
    match path.rsplit_once('#') {
        Some((p, f))
            if p.split('#').next().unwrap_or_default().trim().is_empty() && !f.is_empty() =>
        {
            Err(blank_path())
        }
        Some((p, f)) if !p.is_empty() && !f.trim().is_empty() => {
            let separator = p.len();
            Ok(Selection::Suffix { path, separator })
        }
        _ => Err(invalid(
            "vault secret reference must name a field to extract: either add a `field` key, or suffix `path` \
             with `#<field>` (e.g. \"kv/data/app#password\")"
                .to_owned(),
        )),
    }
}

fn invalid(text: String) -> Fail {
    Fail::refused_because(R_INVALID, text)
}

fn blank_path() -> Fail {
    invalid("`path` in secret reference settings must not be blank".to_owned())
}

pub(crate) fn base(addr: &str) -> String {
    addr.trim_end_matches('/').to_owned()
}

/// Validates `base` as an `http`/`https` server URL without query/fragment under both `http::Uri` and `url::Url`.
pub(crate) fn is_a_server_url(base: &str) -> bool {
    !base.contains(['?', '#'])
        && base.parse::<http::Uri>().is_ok_and(|u| {
            matches!(u.scheme_str(), Some("http" | "https"))
                && u.host().is_some_and(|h| !h.is_empty())
        })
        && url::Url::parse(base).is_ok()
}

pub(crate) const API_ROOT: &str = "/v1/";

/// Normalized `{base}/v1/` prefix as formatted by `url::Url`.
pub(crate) fn api(base: &str) -> String {
    let raw = [base, API_ROOT].concat();
    url::Url::parse(&raw).map_or(raw, String::from)
}

/// Builds `{api}{vault_path}` (stripping fragments) and rejects paths escaping `{api}`, targeting the API root,
/// or containing `%2F`/`%5C` separators that a proxy could decode into traversal segments. Percent-encodes `@` and `\`.
pub(crate) fn request_url(api: &str, vault_path: &str) -> Result<String, Fail> {
    let vault_path = vault_path.split('#').next().unwrap_or_default();
    let path = vault_path.trim_start_matches(['/', '\\']);
    let mut raw = String::with_capacity(api.len() + path.len());
    raw.push_str(api);
    raw.push_str(path);
    let parsed = url::Url::parse(&raw).map_err(|e| {
        Fail::failed_because(
            F_INTERNAL,
            format!("request to Vault ({raw}) failed: the request URL is not a valid URL: {e}"),
        )
    })?;
    if !parsed.as_str().starts_with(api) {
        return Err(invalid(format!(
            "vault secret reference path leaves the Vault API ({api}); a secret is read under it"
        )));
    }
    let after_api = parsed.as_str()[api.len()..].trim_start_matches('/');
    // Reject `%2F`/`%5C` in path segments: `url` keeps them encoded, but a proxy decoding them before dot-segment merging could escape `api`.
    let api_path = after_api.split('?').next().unwrap_or_default();
    if api_path
        .as_bytes()
        .windows(3)
        .any(|w| w.eq_ignore_ascii_case(b"%2f") || w.eq_ignore_ascii_case(b"%5c"))
    {
        return Err(invalid(format!(
            "vault secret reference path carries an encoded separator (%2F or %5C), which could leave the Vault \
             API ({api}); write each separator as '/'"
        )));
    }
    if after_api.is_empty() || after_api.starts_with('?') {
        return Err(invalid(format!(
            "vault secret reference path names only the Vault API root ({api}); a secret is read under it"
        )));
    }
    let mut url = String::from(parsed);
    // `url` leaves '@' and a query's '\' literal, and core refuses a FETCH destination that holds either.
    if url[api.len()..].contains(['@', '\\']) {
        let tail = url.split_off(api.len());
        url.push_str(&tail.replace('@', "%40").replace('\\', "%5C"));
    }
    Ok(url)
}

/// Rejects `addr` containing userinfo or an ambiguous `@` after authority (prevents credential loss or host confusion).
/// Refusal text never echoes `addr`.
pub(crate) fn addr_refusal(addr: &str) -> Option<&'static str> {
    if !addr.contains('@') {
        return None;
    }
    let start = match addr.find("://") {
        Some(i) if !addr[..i].contains(['/', '?', '#']) => i + 3,
        _ => 0,
    };
    let end = addr[start..]
        .find(['/', '?', '#'])
        .map_or(addr.len(), |i| start + i);
    if addr[end..].contains('@') || addr.parse::<http::Uri>().is_err() {
        return Some(
            "`addr` is ambiguous: an '@' follows the host, so a credential could be read as the host; write it as %40",
        );
    }
    if addr[start..end].contains('@') {
        return Some(
            "`addr` must not carry a user name or password: the Vault token is the credential; remove the userinfo",
        );
    }
    None
}

/// Captures only the first line of a parser error in a wiping [`SecureString`], dropping multi-line excerpts.
struct FirstLine {
    buf: SecureString,
    done: bool,
}

impl fmt::Write for FirstLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.done {
            return Ok(());
        }
        match s.find('\n') {
            Some(at) => {
                self.buf.push_str(&s[..at]);
                self.done = true;
            }
            None => self.buf.push_str(s),
        }
        Ok(())
    }
}

fn quoted_string_end(after_open: &str) -> Option<usize> {
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => {
                chars.next()?;
            }
            '"' => return Some(idx + 1),
            _ => {}
        }
    }
    None
}

fn backtick_value_end(after_open: &str) -> Option<usize> {
    let mut at = 0;
    while let Some(rel) = after_open[at..].find('`') {
        let end = at + rel + 1;
        let tail = &after_open[end..];
        if tail.is_empty() || tail.starts_with(", ") {
            return Some(end);
        }
        at = end;
    }
    None
}

/// Replaces serde-quoted unexpected values with `<redacted>`,
/// failing closed on unterminated delimiters.
fn redact_line(line: &str) -> String {
    const MARKERS: [(&str, bool); 5] = [
        ("string \"", true),
        ("integer `", false),
        ("floating point `", false),
        ("boolean `", false),
        ("character `", false),
    ];

    let mut out = String::new();
    let mut rest = line;
    while let Some((at, marker, is_string)) = MARKERS
        .iter()
        .filter_map(|&(marker, is_string)| rest.find(marker).map(|at| (at, marker, is_string)))
        .min_by_key(|&(at, _, _)| at)
    {
        let label_end = at + marker.len() - 1;
        out.push_str(&rest[..label_end]);
        out.push_str("<redacted>");
        let after_open = &rest[at + marker.len()..];
        let end = if is_string {
            quoted_string_end(after_open)
        } else {
            backtick_value_end(after_open)
        };
        match end {
            Some(n) => rest = &after_open[n..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Formats a parser error into wiping custody, dropping sonic-rs input excerpts and redacting serde values.
pub(crate) fn plain(error: &impl fmt::Display) -> String {
    let mut first = FirstLine {
        buf: SecureString::new(),
        done: false,
    };
    let _ = write!(first, "{error}");
    let line = first.buf.as_str().trim_end_matches('\r');
    redact_line(line)
}

/// Forces JSON object deserialization; derived struct visitors otherwise accept JSON arrays as positional fields.
pub(crate) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OnlyAnObject<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for OnlyAnObject<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(OnlyAnObject(PhantomData))
            .map(Object)
    }
}

#[cfg(test)]
mod plain_tests {
    use super::*;
    use crate::migrate;

    #[test]
    fn numeric_and_boolean_credential_inputs_never_leak_in_config_or_reference_refusals() {
        for (bag, canary) in [
            (
                r#"{"addr":"https://v:8200","token":987654321}"#,
                "987654321",
            ),
            (r#"{"addr":"https://v:8200","token":-424242}"#, "424242"),
            (r#"{"addr":"https://v:8200","token":3.14159}"#, "3.14159"),
            (r#"{"addr":"https://v:8200","token":true}"#, "true"),
            (r#"{"addr":8675309,"token":{"$secret":1}}"#, "8675309"),
            (
                r#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":-77777}"#,
                "77777",
            ),
            (
                r#"{"addr":"https://v:8200","token":{"$secret":1},"timeout_secs":12.345}"#,
                "12.345",
            ),
        ] {
            let err = migrate::read(bag.as_bytes()).err().expect(bag);
            assert!(err.contains(" at line "), "{bag}: {err}");
            assert!(!err.contains(canary), "{bag} leaked {canary}: {err}");
        }
        let err = migrate::read(br#"{"addr":"https://v:8200","token":{"$secret":99999}}"#)
            .err()
            .expect("an out-of-range handle is refused");
        assert!(err.contains("`token.$secret`"), "{err}");
        assert!(!err.contains("99999"), "{err}");

        for (raw, canary) in [
            (r#"{"path":987654321}"#, "987654321"),
            (r#"{"path":"kv/data/app","field":987654321}"#, "987654321"),
            (r#"{"path":"kv/data/app","field":3.14159}"#, "3.14159"),
            (r#"{"path":"kv/data/app","field":true}"#, "true"),
        ] {
            let err = parse(raw.as_bytes()).unwrap_err();
            assert!(
                !err.text().contains(canary),
                "{raw} leaked {canary}: {}",
                err.text()
            );
        }
    }

    #[test]
    fn plain_redacts_all_unexpected_value_kinds_and_discards_multiline_excerpts() {
        assert_eq!(
            plain(&"invalid type: string \"secret \\\"quoted\\\" CANARY\", expected a JSON object at line 1 column 10\n\n\t\"EXCERPT\""),
            "invalid type: string <redacted>, expected a JSON object at line 1 column 10"
        );
        assert_eq!(
            plain(&"invalid type: string \"unterminated CANARY"),
            "invalid type: string <redacted>"
        );
        assert_eq!(
            plain(&"invalid type: integer `987654321`, expected a `{\"$secret\": n}` handle or a token string at line 1 column 36\n\n\t987654321"),
            "invalid type: integer <redacted>, expected a `{\"$secret\": n}` handle or a token string at line 1 column 36"
        );
        assert_eq!(
            plain(&"invalid value: integer `-424242`, expected u64 at line 1 column 12"),
            "invalid value: integer <redacted>, expected u64 at line 1 column 12"
        );
        assert_eq!(
            plain(&"invalid type: floating point `3.14159`, expected u64 at line 1 column 12"),
            "invalid type: floating point <redacted>, expected u64 at line 1 column 12"
        );
        assert_eq!(
            plain(&"invalid type: boolean `true`, expected a string at line 1 column 12"),
            "invalid type: boolean <redacted>, expected a string at line 1 column 12"
        );
        assert_eq!(
            plain(&"invalid type: character ```, expected a string at line 1 column 12"),
            "invalid type: character <redacted>, expected a string at line 1 column 12"
        );
    }
}
