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

use std::fmt;
use std::marker::PhantomData;

use busbar_plugin_sdk::fail::{failed::F_INTERNAL, refused::R_INVALID, Fail};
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
        _ => Err(invalid(format!(
            "vault secret reference must name a field to extract: either add a `field` key, or suffix `path` \
             with `#<field>` (e.g. \"kv/data/app#password\"); got path {path:?}"
        ))),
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
/// REFUSED `R_INVALID`: the path leaves or names only the root of `{addr}/v1/`. FAILED `F_INTERNAL`: the request URL is not a valid URL.
pub(crate) fn request_url(api: &str, vault_path: &str) -> Result<String, Fail> {
    let path = vault_path.trim_start_matches('/');
    let mut raw = String::with_capacity(api.len() + path.len());
    raw.push_str(api);
    raw.push_str(path);
    let mut parsed = url::Url::parse(&raw).map_err(|e| {
        Fail::failed_because(
            F_INTERNAL,
            format!("request to Vault ({raw}) failed: the request URL is not a valid URL: {e}"),
        )
    })?;
    parsed.set_fragment(None);
    if !parsed.as_str().starts_with(api) {
        return Err(invalid(format!(
            "vault secret reference path {vault_path:?} leaves the Vault API ({api}); a secret is read under it"
        )));
    }
    let after_api = parsed.as_str()[api.len()..].trim_start_matches('/');
    if after_api.is_empty() || after_api.starts_with('?') {
        return Err(invalid(format!(
            "vault secret reference path {vault_path:?} names only the Vault API root ({api}); a secret is read under it"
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

/// A parser error as text that can be shown: sonic-rs appends a fragment of the input near the error (a
/// `\n\n\t...` block) and serde quotes a string it did not expect, so the text is cut to its first line and any
/// quoted string value in it is replaced. A body, a bag or a reference may hold a credential.
pub(crate) fn plain(error: &impl fmt::Display) -> String {
    let text = error.to_string();
    let line = text.lines().next().unwrap_or_default();
    match line.find("string \"") {
        Some(at) => format!("{}string <redacted>", &line[..at]),
        None => line.to_owned(),
    }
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
