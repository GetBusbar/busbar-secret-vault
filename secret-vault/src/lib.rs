// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HashiCorp Vault KV v2 backend for busbar's `kind: secret` plugin family.
//! Reads one field via host `FETCH`/`SECRET` needs; core owns sockets, TLS, caching, retries, and scrubbing.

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

/// Instance settings schema (current and legacy shapes).
const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");
/// Reference settings schema; `#field` syntax requires the full path and is validated in `resolve`.
const REFERENCE_SCHEMA: &str = include_str!("reference.schema.json");

const TOKEN_HEADER: &str = "X-Vault-Token";

/// HashiCorp Vault secret source plugin instance.
pub struct Vault {
    /// Normalized `{addr}/v1/` request prefix.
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
        // Report the normalized URL prefix so core judges the exact host requests dial (e.g. decimal IPs).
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
        // Extract value and optional Vault lease in one stack-wiped pass; core maps lease to TTL.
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

/// Validates `token` is non-empty and valid as an RFC 9110 `X-Vault-Token` header value.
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

/// Returns true if `token` has a C0 control (except HTAB) or DEL; shared by `sendable` and `migrate::read`.
pub(crate) fn has_control_byte(token: &[u8]) -> bool {
    token.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// Maps token-resolution errors without blaming Vault (missing token is `R_CONFIG`, not `R_NOT_FOUND`).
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

/// Maps host FETCH errors without exposing host internals beyond the error class.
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
        // Host aborts replies past `max_body` before status reaches `judge`.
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

/// Parses numeric `Retry-After` seconds per RFC 9110 (case-insensitive header, SP/HTAB OWS only).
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
