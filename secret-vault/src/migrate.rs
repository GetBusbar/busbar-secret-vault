// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parses current and legacy Vault instance settings and emits canonical settled config plus core fragments.
//! Legacy `timeout_secs` maps to `CoreSection::Limits` (`timeout_ms`); inline literal `token` triggers `CoreSection::Lift`.

use std::fmt;

use busbar_plugin_sdk::need::{SecretHandle, TrustHandle};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::{CoreSection, Full, Settled as Sink};
use serde::de::{self, MapAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

pub(crate) const TOKEN_POINTER: &str = "/token";
pub(crate) const CA_POINTER: &str = "/ca_cert_pem";
/// Core ceiling for `limits.timeout_ms` (10 minutes).
const MAX_TIMEOUT_MS: u64 = 600_000;
/// Maximum valid `$secret` / `$trust` handle ID.
const MAX_HANDLE: u32 = 65_535;

/// Secret handle or legacy literal token. Uses [`TokenVisitor`] instead of `#[serde(untagged)]` because
/// the SDK's borrowed JSON reader presents numbers with an exact-number map representation that would
/// not match an untagged `u32` variant cleanly.
#[derive(Serialize)]
#[serde(untagged)]
enum Token<'a> {
    Handle {
        #[serde(rename = "$secret")]
        secret: u32,
    },
    Literal(&'a str),
}

impl<'de: 'a, 'a> Deserialize<'de> for Token<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TokenVisitor)
    }
}

/// Decodes a token string or `{"$secret": n}`; `read` checks the range, because the SDK reader discards visitor text.
struct TokenVisitor;

impl<'de> Visitor<'de> for TokenVisitor {
    type Value = Token<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a `{\"$secret\": n}` handle or a token string")
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(Token::Literal(v))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut secret: Option<u32> = None;
        while let Some(key) = map.next_key::<&str>()? {
            if key != "$secret" {
                // The SDK reader also presents a bare number as a map, so this is a wrong shape either way.
                return Err(de::Error::invalid_type(Unexpected::Map, &self));
            }
            if secret.is_some() {
                return Err(de::Error::duplicate_field("$secret"));
            }
            secret = Some(map.next_value()?);
        }
        secret
            .map(|secret| Token::Handle { secret })
            .ok_or_else(|| de::Error::missing_field("$secret"))
    }
}

/// Trust handle object `{"$trust": n}`; decoded via [`crate::reference::Object`] to reject arrays.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    #[serde(rename = "$trust")]
    trust: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag<'a> {
    /// `addr` and `token` are required; `read` refuses their absence so the refusal can name them.
    #[serde(borrow, default)]
    addr: Option<&'a str>,
    #[serde(borrow, default)]
    token: Option<Token<'a>>,
    #[serde(default, deserialize_with = "trust_handle")]
    ca_cert_pem: Option<Trust>,
    /// Legacy request timeout in seconds; explicit `null` is rejected, not treated as absent.
    #[serde(default, deserialize_with = "stated_seconds")]
    timeout_secs: Option<u64>,
}

fn trust_handle<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Trust>, D::Error> {
    Option::<crate::reference::Object<Trust>>::deserialize(deserializer)
        .map(|handle| handle.map(|crate::reference::Object(trust)| trust))
}

/// Rejects explicit `null` (default `Option` deserialization would treat it as `None`).
fn stated_seconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

#[derive(Serialize)]
struct Canonical<'a> {
    addr: &'a str,
    token: &'a Token<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert_pem: Option<&'a Trust>,
}

pub(crate) enum TokenSource {
    Handle(SecretHandle),
    /// Legacy literal token held only for the migrating boot; wiped on drop.
    Literal(SecureVec),
}

pub(crate) struct Settled {
    pub config: SecureVec,
    pub core_cfg: Vec<(CoreSection, Vec<u8>)>,
}

impl Settled {
    pub(crate) fn write(&self, w: &mut Sink<'_, '_>) -> Result<(), Full> {
        w.config(&self.config)?;
        self.core_cfg
            .iter()
            .try_for_each(|(section, value)| w.core(*section, "", value))
    }
}

pub(crate) struct Read {
    pub base: String,
    pub token: TokenSource,
    pub trust: TrustHandle,
    pub settled: Option<Settled>,
}

fn refuse(why: &str) -> String {
    format!("invalid hashicorp-vault plugin config: {why}")
}

/// Parses and validates current or legacy Vault settings; error text never quotes values.
pub(crate) fn read(config: &[u8]) -> Result<Read, String> {
    if config.iter().all(u8::is_ascii_whitespace) {
        return Err(
            "hashicorp-vault plugin requires config (addr, token); none provided".to_owned(),
        );
    }
    let mut decoded = SecureVec::zeroed(config.len());
    let crate::reference::Object(bag): crate::reference::Object<Bag<'_>> =
        busbar_plugin_sdk::json::from_slice_borrowed(config, &mut decoded)
            .map_err(|e| refuse(&crate::reference::plain(&e)))?;
    let (addr, token) = match (bag.addr, &bag.token) {
        (Some(addr), Some(token)) => (addr, token),
        (None, None) => return Err(refuse("`addr` and `token` are required")),
        (None, Some(_)) => return Err(refuse("`addr` is required")),
        (Some(_), None) => return Err(refuse("`token` is required")),
    };
    if let Some(why) = crate::reference::addr_refusal(addr) {
        return Err(refuse(why));
    }
    let base = crate::reference::base(addr);
    if !crate::reference::is_a_server_url(&base) {
        return Err(refuse(
            "`addr` must be an http:// or https:// URL naming the Vault server (e.g. https://vault.internal:8200), \
             with no query or fragment",
        ));
    }
    if bag.timeout_secs == Some(0) {
        return Err(refuse("`timeout_secs` must be at least 1"));
    }
    if matches!(token, Token::Handle { secret } if !(1..=MAX_HANDLE).contains(secret)) {
        return Err(refuse("`token.$secret` must be from 1 to 65535"));
    }
    if matches!(token, Token::Literal(s) if s.is_empty()) {
        return Err(refuse("`token` must not be empty"));
    }
    if matches!(token, Token::Literal(s) if crate::has_control_byte(s.as_bytes())) {
        return Err(refuse(
            "`token` must not contain a control character (such as CR, LF or NUL): it is sent as the \
             X-Vault-Token header",
        ));
    }
    if bag
        .ca_cert_pem
        .as_ref()
        .is_some_and(|t| !(1..=MAX_HANDLE).contains(&t.trust))
    {
        return Err(refuse("`ca_cert_pem.$trust` must be from 1 to 65535"));
    }
    let settled = settled(addr, token, &bag)?;
    Ok(Read {
        base,
        token: match token {
            Token::Handle { secret } => TokenSource::Handle(SecretHandle(*secret)),
            Token::Literal(s) => TokenSource::Literal(SecureVec::from(s.as_bytes())),
        },
        trust: bag
            .ca_cert_pem
            .as_ref()
            .map_or(TrustHandle::NONE, |t| TrustHandle(t.trust)),
        settled,
    })
}

fn settled(addr: &str, token: &Token<'_>, bag: &Bag<'_>) -> Result<Option<Settled>, String> {
    let literal = matches!(token, Token::Literal(_));
    if bag.timeout_secs.is_none() && !literal {
        return Ok(None);
    }
    let canonical = Canonical {
        addr,
        token,
        ca_cert_pem: bag.ca_cert_pem.as_ref(),
    };
    // Serialize directly into a wiping buffer so failed writes drop without leaving plain copies.
    let mut config = SecureVec::new();
    busbar_plugin_sdk::json::to_writer(&mut config, &canonical)
        .map_err(|_| refuse("could not serialize the canonical settings"))?;
    let mut core = Vec::new();
    if let Some(secs) = bag.timeout_secs {
        let ms = secs.saturating_mul(1000).min(MAX_TIMEOUT_MS);
        core.push((
            CoreSection::Limits,
            format!("{{\"timeout_ms\":{ms}}}").into_bytes(),
        ));
    }
    if literal {
        core.push((
            CoreSection::Lift,
            format!("\"{TOKEN_POINTER}\"").into_bytes(),
        ));
    }
    Ok(Some(Settled {
        config,
        core_cfg: core,
    }))
}
