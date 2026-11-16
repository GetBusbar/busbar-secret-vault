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
//! `kv/data/openai` for a `kv/` mount holding a secret at `openai`); this crate never prepends a mount or a
//! `data/` segment. A reference names the field with a `#field` suffix on `path` or a `field` key (see
//! [`reference`]).
//!
//! ## What core does instead (IF §12)
//!
//! The plugin opens no socket and holds no timer, cache, retry or redaction. Custody caches, retries and scrubs;
//! TLS, redirects (never followed), the call timeout (`limits.timeout_ms`) and transport security are the
//! connector's. The token is a secret handle (`{"$secret": n}` at `/token`) resolved by a SECRET Need on each
//! call and never held; the operator CA is a trust handle (`$trust`, `/ca_cert_pem`) the FETCH names. `check`
//! states the one endpoint this config will FETCH (TRANSPORT-SECURITY-POLICY §5); core judges it.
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

mod judge;
mod migrate;
mod reference;
#[cfg(test)]
mod tests;

use busbar_plugin_abi::fail::{
    failed::{F_TIMEOUT, F_UNAVAILABLE},
    refused::{R_CONFIG, R_DENIED},
    Fail,
};
use busbar_plugin_abi::need::need::{self as step, Fetch, NeedErr};
use busbar_plugin_abi::need::{egress, ChainBytes, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled as answer, Full, Out, Reply, Writer as _};
use busbar_plugin_abi::{secret, Secret};
use zeroize::Zeroizing;

use migrate::{Settled, TokenSource, CA_POINTER, TOKEN_POINTER};

busbar_plugin_abi::plugin!(Secret, Vault, former_names: "vault,busbar-hashicorp-vault");

/// The JSON Schema of the bag (IF §7.2 D_SCHEMA): every shape `check` and `open` accept, current and older.
const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");
/// The JSON Schema of one reference's `settings` (IF §8.2 D_REF_SCHEMA): what core's binder checks before any
/// resolve. The `#field` rule needs the whole `path`, so `resolve` judges it.
const REFERENCE_SCHEMA: &str = include_str!("reference.schema.json");

/// The header of the request that carries the token.
const TOKEN_HEADER: &str = "X-Vault-Token";

/// One instance: where Vault is, how to get the token, which CA to add, and what `open` converted.
pub struct Vault {
    base: String,
    token: TokenSource,
    trust: TrustHandle,
    settled: Option<Settled>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("addr", &self.base)
            .field("token", &"<redacted>")
            .field("ca_cert_pem", &(self.trust != TrustHandle::NONE))
            .finish()
    }
}

impl Open for Vault {
    async fn open(
        _h: &'static busbar_plugin_abi::host::Host,
        config: ChainBytes,
    ) -> Result<Self, Fail> {
        let read = config
            .with(migrate::read)
            .map_err(|text| Fail::refused_because(R_CONFIG, text))?;
        Ok(Vault {
            base: reference::base(&read.addr),
            token: read.token,
            trust: read.trust,
            settled: read.settled,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(settled) = &self.settled else {
            return Ok(());
        };
        answer::config(w, &settled.config)?;
        for (section, value) in &settled.core_cfg {
            answer::core_cfg(w, *section, "", value)?;
        }
        Ok(())
    }

    fn check(
        _h: &busbar_plugin_abi::host::Host,
        config: &[u8],
        ends: &mut Endpoints<'_>,
    ) -> Result<(), Fail> {
        let read = migrate::read(config).map_err(|text| Fail::refused_because(R_CONFIG, text))?;
        let mut url = reference::base(&read.addr);
        url.push_str("/v1/");
        ends.fetch(&url, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(SETTINGS_SCHEMA)
            .secret_path(TOKEN_POINTER)
            .trust_path(CA_POINTER)
            .item(secret::tag::D_REF_SCHEMA, REFERENCE_SCHEMA.as_bytes());
    }
}

impl Secret for Vault {
    async fn resolve(
        &self,
        _h: &'static busbar_plugin_abi::host::Host,
        request: ChainBytes,
    ) -> Result<Reply, Fail> {
        let (vault_path, field) = request.with(reference::parse)?;
        let url = reference::request_url(&self.base, &vault_path)?;
        let token = self.token_bytes(&url).await?;
        let headers: [(&str, &[u8]); 1] = [(TOKEN_HEADER, token.as_slice())];
        let call = Fetch {
            method: "GET",
            url: &url,
            headers: &headers,
            body: &[],
            max_body: judge::MAX_RESPONSE_BYTES as u64 + 1,
            trust: self.trust,
            cert: None,
            egress: egress::OPERATOR_INFRASTRUCTURE,
        };
        let fetched = step::fetch(&call)
            .await
            .map_err(|e| transport_fail(&url, e))?;
        let body = Zeroizing::new(fetched.body);
        let retry_after = fetched
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, value)| std::str::from_utf8(value).ok()?.trim().parse::<u64>().ok());
        let value = judge::judge(
            &vault_path,
            &field,
            &url,
            fetched.status,
            retry_after,
            &body,
        )?;
        let mut reply = Reply::with_capacity(value.len() + 16);
        reply.put(secret::tag::VALUE, &value)?;
        Ok(reply)
    }
}

impl Vault {
    /// The token's bytes for one request: custody's, by handle, or the 1.x literal of the converting boot. It
    /// must be non-empty and free of control characters (every C0 control but TAB, and DEL: RFC 9110 field
    /// values cannot carry them, so no `X-Vault-Token` header could).
    async fn token_bytes(&self, url: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
        let token = match &self.token {
            TokenSource::Handle(handle) => step::secret(*handle)
                .await
                .map_err(|e| transport_fail(url, e))?,
            TokenSource::Literal(text) => Zeroizing::new(text.as_bytes().to_vec()),
        };
        if token.is_empty() {
            return Err(Fail::refused_because(
                R_CONFIG,
                "invalid hashicorp-vault plugin config: `token` resolved to no secret material",
            ));
        }
        if token.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err(Fail::refused_because(
                R_CONFIG,
                "invalid hashicorp-vault plugin config: `token` resolved to material with a control character \
                 (such as CR, LF or NUL), which cannot be sent as the X-Vault-Token header",
            ));
        }
        Ok(token)
    }
}

/// A Need that did not answer: names the configured request URL, never the host's reason beyond its class.
fn transport_fail(url: &str, error: NeedErr) -> Fail {
    let text = format!("request to Vault ({url}) failed");
    match error {
        NeedErr::Denied => {
            Fail::refused_because(R_DENIED, format!("{text}: core refused the step"))
        }
        NeedErr::Timeout => Fail::failed_because(F_TIMEOUT, format!("{text}: the step timed out")),
        NeedErr::Unavailable | NeedErr::Closed | NeedErr::Tls => Fail::failed_because(
            F_UNAVAILABLE,
            format!("{text}: Vault is unreachable or its TLS failed"),
        ),
        other => Fail::from(other),
    }
}
