// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **HashiCorp Vault** backend for busbar's `kind: secret` plugin family, on the MIN-3 plugin ABI
//! (`busbar-plugin-abi`). This crate is the logic; the dropped-in `cdylib` is the sibling
//! `busbar-secret-vault-plugin` crate, which exports [`PLUGIN`].
//!
//! ## What it does
//!
//! Reads one field out of a Vault [KV v2 secrets
//! engine](https://developer.hashicorp.com/vault/docs/secrets/kv/kv-v2) entry over Vault's HTTP API, through the
//! host's FETCH Need:
//!
//! ```text
//! GET {addr}/v1/{path}          Header: X-Vault-Token: <token>
//! => { "data": { "data": { "<field>": "...", ... }, "metadata": {...} } }
//! ```
//!
//! `path` is the FULL v1 API path including the KV v2 `data/` segment the engine requires (e.g.
//! `kv/data/app` for a `kv/` mount holding a secret at `app`); this crate never prepends a mount or a
//! `data/` segment, and a path that climbs out of `{addr}/v1/` is refused. A reference names the field with a
//! `#field` suffix on `path` or a `field` key (see [`reference`]).
//!
//! ## What core does instead (IF §12)
//!
//! The plugin opens no socket and holds no timer, cache, retry or redaction. Custody caches, retries and scrubs;
//! TLS, redirects (never followed), the call timeout (`limits.timeout_ms`) and transport security are the
//! connector's. The token is a secret handle (`{"$secret": n}` at `/token`) resolved by a SECRET Need on each
//! call and never held (only the 1.5.5 literal of a converting boot is held, wiped on drop); the operator CA is
//! a trust handle (`$trust`, `/ca_cert_pem`) the FETCH names. `check` states the one endpoint this config will
//! FETCH (TRANSPORT-SECURITY-POLICY §5); core judges it.
//!
//! ## Open is the migration (IF §47)
//!
//! `open` accepts the 1.5.5 bag too (`timeout_secs`, a literal `token`) and answers the canonical bag, the
//! `limits.timeout_ms` fragment and the CORE_CFG(LIFT) for the literal through `settled` (see [`migrate`]).
//!
//! ## Errors
//!
//! Fail-closed and specific: a 404, a 401/403, a 429 and a 5xx are distinct, human-readable answers
//! (see [`judge`]). No refusal carries the token, the material or any text of Vault's reply; an empty field is
//! refused, never resolved empty.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(test)]
mod borrowed_json_tests;
mod judge;
mod migrate;
mod reference;
#[cfg(test)]
mod tests;

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_TIMEOUT, F_UNAVAILABLE},
    refused::{R_CONFIG, R_DENIED},
    Fail,
};
use busbar_plugin_sdk::typed::secret::{Secret, Value};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, Ctx, Describe, Endpoints, Fetch, Full, NeedErr, Plugin,
    Settled as Sink, TrustHandle,
};

use migrate::{Settled, TokenSource, CA_POINTER, TOKEN_POINTER};

busbar_plugin_sdk::typed_plugin!(Secret, Vault, former_names: "vault,busbar-hashicorp-vault");

/// The JSON Schema of the bag (IF §7.2 D_SCHEMA): every shape `check` and `open` accept, current and older.
const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");
/// The JSON Schema of one reference's `settings` (IF §8.2 D_REF_SCHEMA): what core's binder checks before any
/// resolve. The `#field` rule needs the whole `path`, so `resolve` judges it.
const REFERENCE_SCHEMA: &str = include_str!("reference.schema.json");

/// The header of the request that carries the token.
const TOKEN_HEADER: &str = "X-Vault-Token";

/// One instance: where Vault's API is, how to get the token, which CA to add, and what `open` converted.
pub struct Vault {
    /// `{addr}/v1/`, the prefix of every request URL ([`reference::api`]).
    api: String,
    token: TokenSource,
    trust: TrustHandle,
    settled: Option<Settled>,
}

impl Plugin for Vault {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'_>, settings: &[u8]) -> Result<Self, Fail> {
        let read = migrate::read(settings).map_err(|text| Fail::refused_because(R_CONFIG, text))?;
        Ok(Vault {
            api: reference::api(&read.base),
            token: read.token,
            trust: read.trust,
            settled: read.settled,
        })
    }

    fn settled(&self, out: &mut Sink<'_, '_>) -> Result<(), Full> {
        self.settled.as_ref().map_or(Ok(()), |s| s.write(out))
    }

    fn check(_cx: Ctx<'_>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // The endpoint is the prefix every read is built on ([`reference::api`]), as the url crate writes it, so the
        // host core judges is the host a read goes to (`http://2852039166` is read as `http://169.254.169.254`).
        let base = migrate::read(settings)
            .map_err(|text| Fail::refused_because(R_CONFIG, text))?
            .base;
        ends.fetch(&reference::api(&base), egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path(TOKEN_POINTER)
            .trust_path(CA_POINTER)
            .endpoint_path(endpoint_purpose::FETCH, "/addr");
    }
}

impl Secret for Vault {
    /// The reference read and the URL built before any host I/O: what `fetch` needs.
    type Pending = (reference::Selection, String);
    const REF_SCHEMA: &'static str = REFERENCE_SCHEMA;

    fn resolve(
        &self,
        _cx: Ctx<'_>,
        reference: &[u8],
        _out: &mut Value<'_>,
    ) -> Result<Option<Self::Pending>, Fail> {
        let selection = reference::parse(reference)?;
        let url = reference::request_url(&self.api, selection.parts().0)?;
        Ok(Some((selection, url)))
    }

    async fn fetch(
        &self,
        cx: Ctx<'static>,
        (selection, url): Self::Pending,
        out: &mut Value<'_>,
    ) -> Result<(), Fail> {
        let (vault_path, field) = selection.parts();
        // The token for this one request: custody's, by handle, or the 1.x literal of the converting boot, lent.
        let held;
        let token: &[u8] = match &self.token {
            TokenSource::Handle(handle) => {
                held = cx.need(*handle).await.map_err(token_fail)?;
                &held
            }
            TokenSource::Literal(text) => text,
        };
        sendable(token)?;
        let fetched = cx
            .need(&Fetch {
                method: "GET",
                url: &url,
                headers: &[(TOKEN_HEADER, token)],
                body: &[],
                max_body: judge::MAX_RESPONSE_BYTES as u64 + 1,
                trust: self.trust,
                cert: None,
                egress: egress::OPERATOR_INFRASTRUCTURE,
            })
            .await
            .map_err(|e| transport_fail(&url, e))?;
        let retry_after = if fetched.status == http::StatusCode::TOO_MANY_REQUESTS.as_u16() {
            retry_after_s(&fetched.headers)
        } else {
            None
        };
        // The value and the backend's one fact: the lease Vault stated for this read (secret 3.0, E.6),
        // collected in one guarded response parse and stack wipe. Core alone turns the lease into a cache TTL.
        judge::judge_with_lease(
            vault_path,
            field,
            &url,
            fetched.status,
            retry_after,
            &fetched.body,
            |value, lease_s| {
                out.put(value)?;
                lease_s.map_or(Ok(()), |seconds| out.lease_s(seconds))
            },
        )?
    }
}

/// Whether `token` can be sent as the `X-Vault-Token` header: non-empty and free of control characters (every
/// C0 control but TAB, and DEL: RFC 9110 field values cannot carry them).
fn sendable(token: &[u8]) -> Result<(), Fail> {
    if token.is_empty() {
        return Err(Fail::refused_because(
            R_CONFIG,
            "invalid hashicorp-vault plugin config: `token` resolved to no secret material",
        ));
    }
    if has_control_byte(token) {
        return Err(Fail::refused_because(
            R_CONFIG,
            "invalid hashicorp-vault plugin config: `token` resolved to material with a control character \
             (such as CR, LF or NUL), which cannot be sent as the X-Vault-Token header",
        ));
    }
    Ok(())
}

/// Whether `token` holds a byte no header field value can carry: a C0 control other than TAB, or DEL. Shared by
/// [`sendable`] and `migrate::read`, so `check` refuses an inline literal that no request could send.
pub(crate) fn has_control_byte(token: &[u8]) -> bool {
    token.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// The SECRET Need for the token did not answer: Vault was never asked, so the text names the token, not Vault,
/// and a token custody cannot find is the instance's config, not a missing secret at the reference's path.
fn token_fail(error: NeedErr) -> Fail {
    const WHY: &str = "the Vault token (`token`) could not be resolved";
    match error {
        NeedErr::Absent => Fail::refused_because(
            R_CONFIG,
            format!("{WHY}: its secret reference names no secret"),
        ),
        NeedErr::Denied => Fail::refused_because(R_DENIED, format!("{WHY}: core refused the step")),
        NeedErr::Timeout => Fail::failed_because(F_TIMEOUT, format!("{WHY}: the step timed out")),
        NeedErr::Unavailable | NeedErr::Closed | NeedErr::Tls => Fail::failed_because(
            F_UNAVAILABLE,
            format!("{WHY}: its secret source is unavailable"),
        ),
        other => Fail::from(other),
    }
}

/// A Need that did not answer: names the configured request URL, never the host's reason beyond its class.
fn transport_fail(url: &str, error: NeedErr) -> Fail {
    let (code, why) = match error {
        NeedErr::Denied => {
            return Fail::refused_because(
                R_DENIED,
                format!("request to Vault ({url}) failed: core refused the step"),
            )
        }
        NeedErr::Timeout => (F_TIMEOUT, "the step timed out"),
        NeedErr::Unavailable | NeedErr::Closed | NeedErr::Tls => {
            (F_UNAVAILABLE, "Vault is unreachable or its TLS failed")
        }
        // The host stops a reply past `max_body` before its status reaches `judge`: the body cap, named here.
        NeedErr::Limit => {
            let cap = judge::MAX_RESPONSE_BYTES;
            return Fail::failed_because(
                F_LIMIT,
                format!(
                    "request to Vault ({url}) failed: Vault's reply exceeds the {cap}-byte response cap"
                ),
            );
        }
        other => return Fail::from(other),
    };
    Fail::failed_because(code, format!("request to Vault ({url}) failed: {why}"))
}

/// The `Retry-After` a 429 states, in whole seconds: the header by any case, stripped of RFC 9110 HTTP OWS
/// (`SP` / `HTAB`), and consisting only of ASCII digits fitting in `u64`; anything else (signs, whitespace other
/// than `SP`/`HTAB`, empty values, HTTP-dates, or overflow) is no hint.
fn retry_after_s<N: AsRef<str>, V: AsRef<[u8]>>(headers: &[(N, V)]) -> Option<u64> {
    headers
        .iter()
        .find(|(name, _)| name.as_ref().eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| {
            let trimmed = std::str::from_utf8(value.as_ref())
                .ok()?
                .trim_matches([' ', '\t']);
            (!trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()))
                .then(|| trimmed.parse::<u64>().ok())
                .flatten()
        })
}
