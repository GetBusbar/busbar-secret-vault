// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One reference's `settings` object (what `resolve` receives, IF §8.2) and the request URL it names.
//!
//! A reference names the field to extract in one of two ways:
//!
//! - `{ "path": "kv/data/app#password" }`: the `#field` suffix; `path` is split on the LAST `#`.
//! - `{ "path": "kv/data/app", "field": "password" }`: two keys. When both are given, `field` wins.
//!
//! The URL is `{addr}/v1/{path}`, parsed as 1.5.5's `url` crate parsed it: `\` becomes `/`, `.` segments are
//! dropped, `..` pops the segment before it, tabs and newlines are removed, and a `#` starts the URL fragment,
//! which is never sent.

use std::fmt::{self, Write as _};
use std::marker::PhantomData;

use busbar_plugin_sdk::fail::{failed::F_INTERNAL, refused::R_INVALID, Fail};
use busbar_plugin_sdk::secure::SecureString;
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// The reference's shape: `path` and the optional `field`, nothing else. A non-string `field`, a missing `path`
/// and any other key are refused (fail-closed), never ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: String,
    #[serde(default, deserialize_with = "stated_field")]
    field: Option<String>,
}

/// A `field` that is written is a string (serde's own `Option` reads `null` as absent).
fn stated_field<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// The vault path and field a reference names: the two keys as given, or a suffixed `path` kept in its decoded
/// string, split at `separator` (the last `#`), for the lifetime of the request.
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

/// The vault path and field a reference's settings bytes name.
///
/// # Errors
/// REFUSED `R_INVALID`, naming what is wrong. No text carries a value.
pub(crate) fn parse(settings: &[u8]) -> Result<Selection, Fail> {
    let Object(Reference { path, field }) = sonic_rs::from_slice(settings).map_err(|e| {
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
        // The request URL ends `path` at its first `#` (a fragment is never sent), so a path blank before it would
        // read the API root: blank, as the suffix form `#field` is.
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

/// `addr` as every request is built on it: its trailing slashes removed (userinfo is refused by [`addr_refusal`]).
pub(crate) fn base(addr: &str) -> String {
    addr.trim_end_matches('/').to_owned()
}

/// Whether `base`, what every request URL is built on, is an absolute `http` or `https` URL with a host and no
/// query or fragment (judged by `http::Uri`), and parses with the `url` crate too, which builds every request URL
/// ([`api`], [`request_url`]).
pub(crate) fn is_a_server_url(base: &str) -> bool {
    !base.contains(['?', '#'])
        && base.parse::<http::Uri>().is_ok_and(|u| {
            matches!(u.scheme_str(), Some("http" | "https"))
                && u.host().is_some_and(|h| !h.is_empty())
        })
        && url::Url::parse(base).is_ok()
}

/// Vault's HTTP API root, appended to the configured base for endpoint declarations and reads.
pub(crate) const API_ROOT: &str = "/v1/";

/// `{base}/v1/`, the prefix of every request URL, as the `url` crate writes it. A base that crate cannot parse is
/// kept as written; each request then fails on it, naming it.
pub(crate) fn api(base: &str) -> String {
    let raw = [base, API_ROOT].concat();
    url::Url::parse(&raw).map_or(raw, String::from)
}

/// The URL a read of `vault_path` goes to, normalised as the `url` crate parses `{addr}/v1/{path}`; the fragment
/// a `#` starts is dropped. `api` is [`api`]'s prefix, and the URL stays under it: the token rides the request, so
/// a path that climbs out of the Vault API (`..`) is refused, never sent to whatever else answers on that host.
///
/// # Errors
/// REFUSED `R_INVALID`: the path leaves or names only the root of `{addr}/v1/`, or carries an encoded separator
/// (`%2F`, `%5C`) that a proxy could decode into one after the dot segments were merged. FAILED `F_INTERNAL`: the
/// request URL is not a valid URL.
pub(crate) fn request_url(api: &str, vault_path: &str) -> Result<String, Fail> {
    let vault_path = vault_path.split('#').next().unwrap_or_default();
    let path = vault_path.trim_start_matches('/');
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
    // `url` keeps `%2F` and `%5C` encoded, so `..%2f..%2fother` is one segment to it, under the API; a proxy that
    // decodes them before merging dot segments would route the token out of it. A Vault path never needs either.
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
    Ok(parsed.into())
}

/// Why `addr`, as written, cannot be trusted to name one host, or `None` when it can. The authority is the text
/// after `://` (when a scheme is there, else from the start) up to the first `/`, `?` or `#`. The texts never
/// echo any part of `addr`: it may hold a credential.
///
/// * an `@` after the authority, or any `@` in an `addr` that does not parse, is ambiguous: `https://tok/en@host`
///   reads as host `tok`, so the Vault token would go to the wrong host;
/// * any userinfo (an `@` inside the authority) is refused: the Vault token is the credential, and a stripped
///   userinfo would be a credential silently dropped.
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

/// Captures only the first line of a formatted parser error in wiping custody (`SecureString`),
/// discarding any trailing multi-line input excerpt (such as sonic-rs's `\n\n\t...` block) without
/// copying it onto the heap.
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

/// Byte offset just past the closing unescaped `"` of a serde-quoted string starting at `after_open`,
/// or `None` if unterminated.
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

/// Byte offset just past the closing `` ` `` of a serde backtick-quoted value starting at `after_open`,
/// preferring a closing backtick at end-of-line or before serde's `, expected ...` separator.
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

/// Replace any serde-rendered unexpected value (`string "..."`, `integer \`...\``, `floating point \`...\``,
/// `boolean \`...\``, `character \`...\``) with `<redacted>`, failing closed if a delimiter is unterminated.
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

/// A parser error as text that can be shown: sonic-rs appends a fragment of the input near the error (a
/// `\n\n\t...` block) and serde quotes unexpected values (strings, numbers, booleans, characters), so the
/// error is formatted into wiping custody (`SecureString`) up to the first newline only and every quoted
/// unexpected value in that line is replaced before returning an ordinary `String`. A body, a bag or a
/// reference may hold a credential.
pub(crate) fn plain(error: &impl fmt::Display) -> String {
    let mut first = FirstLine {
        buf: SecureString::new(),
        done: false,
    };
    let _ = write!(first, "{error}");
    let line = first.buf.as_str().trim_end_matches('\r');
    redact_line(line)
}

/// A settings object read as a JSON object and nothing else. serde's derived struct visitor also takes a JSON
/// array as the fields in declaration order, and sonic-rs hands it one, so `["kv/data/app#x"]` would read as
/// `{"path": "kv/data/app#x"}`. This asks the parser for a map only; the fields are then read by `T`'s own
/// derive (`deny_unknown_fields`, defaults) straight from the parser, nothing buffered.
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
            (
                r#"{"addr":"https://v:8200","token":{"$secret":99999}}"#,
                "99999",
            ),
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
