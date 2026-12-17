// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one place that knows an older settings bag (IF §47, §12.10, rule 8): `read` takes the bag `open` and
//! `check` receive, in any shape this plugin supports, and `settled` turns an older one into the canonical bag
//! and the core config fragments it carried. Reached only from `Open::open` and `Open::check`; `Open::settled`
//! writes what `open` kept.
//!
//! The marker is the bag itself: the current bag has `addr`, a `$secret` handle at `token` and, optionally, a
//! `$trust` handle or null at `ca_cert_pem`. Anything else this plugin supports is converted, once, on every
//! load path:
//!
//! - `timeout_secs` (1.5.5) leaves the bag for this instance's `limits.timeout_ms`: CORE_CFG(LIMITS, "",
//!   `{"timeout_ms": n}`), capped at core's own ceiling (§12.22).
//! - a literal `token` string (1.5.5 inline credential, handed over unbound by `bind_any`) stays at its slot of
//!   the canonical bag, which CORE_CFG(LIFT, "", "/token") names; core writes the 0600 file and the reference
//!   (§12.10 item 3). The value never enters a text.
//!
//! A bag that is current (no older key, token already a handle) answers nothing: one parse, no write.

use std::fmt;

use busbar_plugin_sdk::need::{SecretHandle, TrustHandle};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::{CoreSection, Full, Settled as Sink};
use serde::de::{self, MapAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// The JSON Pointer of the token slot: this plugin's one D_SECRET_PATH.
pub(crate) const TOKEN_POINTER: &str = "/token";
/// The JSON Pointer of the operator CA slot: this plugin's one D_TRUST_PATH.
pub(crate) const CA_POINTER: &str = "/ca_cert_pem";
/// Core's ceiling for an instance's `timeout_ms` (§12.22: numbers up to 600,000).
const MAX_TIMEOUT_MS: u64 = 600_000;
/// The largest `$secret` or `$trust` handle core writes (an integer from 1 to 65535).
const MAX_HANDLE: u32 = 65_535;

/// A secret position as core wrote it, or the 1.x literal an unstamped boot leaves in place. Written untagged;
/// read by [`TokenVisitor`], not by `#[serde(untagged)]`: an untagged enum buffers the value, and a buffered
/// number from sonic-rs (`arbitrary_precision`) is a one-entry map that no longer reads as the handle's `u32`.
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

/// `token` as a string (the 1.x literal) or `{"$secret": n}` exactly as SECRET_SCHEMA states it: the one key,
/// an integer from 1 to 65535. The handle is read with `deserialize_u32` straight from the parser. No text
/// quotes the literal or a key.
struct TokenVisitor;

impl<'de> Visitor<'de> for TokenVisitor {
    type Value = Token<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a `{\"$secret\": n}` handle or a token string")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(Unexpected::Other("boolean"), &self))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(Unexpected::Other("integer"), &self))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(Unexpected::Other("integer"), &self))
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(Unexpected::Other("integer"), &self))
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(Unexpected::Other("integer"), &self))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(
            Unexpected::Other("floating point"),
            &self,
        ))
    }

    fn visit_char<E: de::Error>(self, _: char) -> Result<Self::Value, E> {
        Err(de::Error::invalid_type(
            Unexpected::Other("character"),
            &self,
        ))
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(Token::Literal(v))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut secret = None;
        while let Some(key) = map.next_key::<&str>()? {
            if key != "$secret" {
                return Err(de::Error::custom(
                    "a `token` handle has the one key `$secret`",
                ));
            }
            if secret.is_some() {
                return Err(de::Error::duplicate_field("$secret"));
            }
            let n: u32 = map.next_value()?;
            if !(1..=MAX_HANDLE).contains(&n) {
                return Err(de::Error::invalid_value(
                    Unexpected::Other("out-of-range integer"),
                    &"a `$secret` handle from 1 to 65535",
                ));
            }
            secret = Some(n);
        }
        secret
            .map(|secret| Token::Handle { secret })
            .ok_or_else(|| de::Error::missing_field("$secret"))
    }
}

/// `ca_cert_pem` as core binds it: the one key `$trust`. Read through [`crate::reference::Object`], so a JSON
/// array is never taken as its fields.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    #[serde(rename = "$trust")]
    trust: u32,
}

/// Every key this plugin's bag has had, current and older.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag<'a> {
    addr: &'a str,
    #[serde(borrow)]
    token: Token<'a>,
    #[serde(default, deserialize_with = "trust_handle")]
    ca_cert_pem: Option<Trust>,
    /// 1.5.5's request timeout, in whole seconds. Absent is "not set"; a key that is written must hold a whole
    /// number: `null` is no number and is refused, never read as absent.
    #[serde(default, deserialize_with = "stated_seconds")]
    timeout_secs: Option<u64>,
}

/// `ca_cert_pem`: a trust handle object or null.
fn trust_handle<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Trust>, D::Error> {
    Option::<crate::reference::Object<Trust>>::deserialize(deserializer)
        .map(|handle| handle.map(|crate::reference::Object(trust)| trust))
}

/// A `timeout_secs` that is written is a whole number of seconds (serde's own `Option` reads `null` as absent).
fn stated_seconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

/// The canonical bag: the current keys only, borrowed from the bag it was read from.
#[derive(Serialize)]
struct Canonical<'a> {
    addr: &'a str,
    token: &'a Token<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert_pem: Option<&'a Trust>,
}

/// How a token reaches a request.
pub(crate) enum TokenSource {
    /// A custody handle: resolved by a SECRET Need on every call, never held.
    Handle(SecretHandle),
    /// The 1.x literal of the boot that converted it; wiped when the instance drops.
    Literal(SecureVec),
}

/// What `settled` writes after INSTANCE: the canonical bag (CONFIG) and each core fragment (CORE_CFG).
pub(crate) struct Settled {
    pub config: SecureVec,
    /// (section, value JSON), name always empty.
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

/// The bag in the form the instance runs on.
pub(crate) struct Read {
    /// `addr` without its trailing slashes ([`crate::reference::base`]).
    pub base: String,
    pub token: TokenSource,
    pub trust: TrustHandle,
    pub settled: Option<Settled>,
}

fn refuse(why: &str) -> String {
    format!("invalid hashicorp-vault plugin config: {why}")
}

/// Parse the settings bytes (current or older) and judge each value, so `check` and `open` refuse what could
/// never serve, naming the key. The texts this crate words never quote a value.
///
/// # Errors
/// The operator-facing refusal text.
pub(crate) fn read(config: &[u8]) -> Result<Read, String> {
    if config.iter().all(u8::is_ascii_whitespace) {
        return Err(
            "hashicorp-vault plugin requires config (addr, token); none provided".to_owned(),
        );
    }
    let mut decoded = SecureVec::zeroed(config.len());
    let crate::reference::Object(bag): crate::reference::Object<Bag<'_>> =
        sonic_rs::from_slice_borrowed(config, &mut decoded)
            .map_err(|e| refuse(&crate::reference::plain(&e)))?;
    if let Some(why) = crate::reference::addr_refusal(bag.addr) {
        return Err(refuse(why));
    }
    let base = crate::reference::base(bag.addr);
    if !crate::reference::is_a_server_url(&base) {
        return Err(refuse(
            "`addr` must be an http:// or https:// URL naming the Vault server (e.g. https://vault.internal:8200), \
             with no query or fragment",
        ));
    }
    if bag.timeout_secs == Some(0) {
        return Err(refuse("`timeout_secs` must be at least 1"));
    }
    if matches!(&bag.token, Token::Literal(s) if s.is_empty()) {
        return Err(refuse("`token` must not be empty"));
    }
    if matches!(&bag.token, Token::Literal(s) if crate::has_control_byte(s.as_bytes())) {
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
    let settled = settled(&bag)?;
    Ok(Read {
        base,
        token: match &bag.token {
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

/// The canonical bag and core fragments of an older bag; `None` for a current one.
fn settled(bag: &Bag<'_>) -> Result<Option<Settled>, String> {
    let literal = matches!(bag.token, Token::Literal(_));
    if bag.timeout_secs.is_none() && !literal {
        return Ok(None);
    }
    let canonical = Canonical {
        addr: bag.addr,
        token: &bag.token,
        ca_cert_pem: bag.ca_cert_pem.as_ref(),
    };
    // The serializer writes borrowed fields directly into the final guarded owner.
    // A failed write drops the incomplete guarded output before returning its static diagnostic.
    let mut config = SecureVec::new();
    sonic_rs::to_writer_io(&mut config, &canonical)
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
