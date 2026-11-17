// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Judging one FETCH answer for a read of `field` at `vault_path` from `url`, in this order: 404, 401/403, 429,
//! 5xx, the body cap, 3xx (a redirect is never followed), any other non-2xx, then the JSON, the KV v2 shape and
//! the field. Core owns what a status means for retries and caching (IF §12.3); this module only states the
//! backend's facts (`FACT_BACKEND_STATUS`, `FACT_RETRY_AFTER_S`) on a FAILED answer.
//!
//! Only `data.data.<field>` is decoded, into a wiped buffer; every other value is skipped in place and never
//! copied. A selected string is the material; a non-string value is written as its JSON text (1.5.5 printed
//! the value it parsed), compacted. No refusal carries the token, the material, the body or the names of the
//! fields it holds. An empty or null field is refused, never resolved empty.

use busbar_plugin_abi::fail::{
    fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S},
    failed::{F_BUSY, F_INTERNAL, F_LIMIT, F_PROTOCOL, F_UPSTREAM},
    refused::{R_DENIED, R_INVALID, R_NOT_FOUND},
    Fail,
};
use busbar_plugin_abi::secure::SecureVec;
use sonic_rs::JsonValueTrait as _;

/// Upper bound on a Vault KV v2 response body: generous headroom over a handful of short fields, while bounding
/// the allocation against a hostile or misbehaving endpoint. The FETCH asks for one byte more, so a complete
/// at-limit reply is told from an oversized one.
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// `http`'s status rendering (`"404 Not Found"`).
fn status_text(status: u16) -> String {
    match http::StatusCode::from_u16(status) {
        Ok(s) => s.to_string(),
        Err(_) => format!("{status} <unknown status code>"),
    }
}

/// The material a read yielded, or the classified refusal; its text never carries the token or the material.
///
/// # Errors
/// REFUSED `R_NOT_FOUND`, `R_DENIED` or `R_INVALID`; FAILED `F_BUSY`, `F_UPSTREAM`, `F_LIMIT`, `F_PROTOCOL` or
/// `F_INTERNAL`.
pub(crate) fn judge(
    vault_path: &str,
    field: &str,
    url: &str,
    status: u16,
    retry_after_s: Option<u64>,
    body: &[u8],
) -> Result<SecureVec, Fail> {
    if status == 404 {
        return Err(Fail::refused_because(
            R_NOT_FOUND,
            format!("Vault has no secret at path {vault_path:?} (404 from {url})"),
        ));
    }
    if status == 403 || status == 401 {
        return Err(Fail::refused_because(
            R_DENIED,
            format!(
                "Vault denied reading path {vault_path:?} ({} from {url}): check the token is valid and its \
                 policy grants read on this path",
                status_text(status)
            ),
        ));
    }
    if status == 429 {
        let busy = Fail::failed_because(
            F_BUSY,
            format!(
                "Vault rate limited reading path {vault_path:?}: HTTP {} from {url}",
                status_text(status)
            ),
        )
        .with_fact(FACT_BACKEND_STATUS, u64::from(status));
        return Err(match retry_after_s {
            Some(s) => busy.with_fact(FACT_RETRY_AFTER_S, s),
            None => busy,
        });
    }
    if (500..600).contains(&status) {
        return Err(Fail::failed_because(
            F_UPSTREAM,
            format!(
                "Vault server error reading path {vault_path:?}: HTTP {} from {url}",
                status_text(status)
            ),
        )
        .with_fact(FACT_BACKEND_STATUS, u64::from(status)));
    }
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(Fail::failed_because(
            F_LIMIT,
            format!(
                "Vault response body exceeds the {MAX_RESPONSE_BYTES}-byte cap (path {vault_path:?}, {url})"
            ),
        ));
    }
    if (300..400).contains(&status) {
        return Err(Fail::failed_because(
            F_INTERNAL,
            format!(
                "Vault returned HTTP {} reading path {vault_path:?} ({url}): a redirect is not followed; set \
                 `addr` to the address Vault redirects to (e.g. the active node)",
                status_text(status)
            ),
        ));
    }
    if !(200..300).contains(&status) {
        return Err(Fail::failed_because(
            F_UPSTREAM,
            format!(
                "Vault returned HTTP {} reading path {vault_path:?} ({url})",
                status_text(status)
            ),
        )
        .with_fact(FACT_BACKEND_STATUS, u64::from(status)));
    }
    extract(vault_path, field, body)
}

fn not_kv2(vault_path: &str) -> Fail {
    Fail::refused_because(
        R_INVALID,
        format!(
            "Vault response for path {vault_path:?} has no `data.data` object (not a KV v2 read? check the path \
             includes the `data/` segment, e.g. \"mount/data/name\")"
        ),
    )
}

fn not_json(vault_path: &str, cause: &sonic_rs::Error) -> Fail {
    Fail::failed_because(
        F_PROTOCOL,
        format!(
            "Vault response for path {vault_path:?} is not valid JSON: {}",
            crate::reference::plain(cause)
        ),
    )
}

/// `data.data.<field>` of the KV v2 body.
fn extract(vault_path: &str, field: &str, body: &[u8]) -> Result<SecureVec, Fail> {
    // The whole body must be JSON; after that, an error finding `data.data` is structure, not syntax.
    match sonic_rs::get(body, std::iter::empty::<&str>()) {
        Ok(root) if root.is_object() => {}
        Ok(_) => return Err(not_kv2(vault_path)),
        Err(e) => return Err(not_json(vault_path, &e)),
    }
    match sonic_rs::get(body, ["data", "data"]) {
        Ok(data) if data.is_object() => {}
        _ => return Err(not_kv2(vault_path)),
    }
    let value = match sonic_rs::get(body, ["data", "data", field]) {
        Ok(v) => v,
        Err(e) if e.is_not_found() => {
            return Err(Fail::refused_because(
                R_NOT_FOUND,
                format!("Vault secret at path {vault_path:?} has no field {field:?}"),
            ))
        }
        Err(e) => return Err(not_json(vault_path, &e)),
    };
    let empty_or_null = |what: &str| {
        Fail::refused_because(
            R_INVALID,
            format!(
                "Vault secret at path {vault_path:?} field {field:?} is {what}; a secret must be non-empty \
                 (fail-closed)"
            ),
        )
    };
    if value.is_null() {
        return Err(empty_or_null("null"));
    }
    let raw = value.as_raw_str();
    if value.is_str() {
        let inner = &raw[1..raw.len() - 1];
        let text = if inner.contains('\\') {
            let decoded: String = sonic_rs::from_str(raw).map_err(|e| not_json(vault_path, &e))?;
            // Parser-owned string allocation remains a shared JSON decode-custody follow-up.
            SecureVec::from(decoded.into_bytes())
        } else {
            SecureVec::from(inner.as_bytes())
        };
        if text.is_empty() {
            return Err(empty_or_null("EMPTY"));
        }
        return Ok(text);
    }
    Ok(compact(raw))
}

/// `raw` JSON text without the insignificant whitespace outside its strings: what 1.5.5's value printing wrote
/// for a number, a boolean, an array or an object, in an exactly sized, wiped buffer.
fn compact(raw: &str) -> SecureVec {
    let mut out = SecureVec::with_capacity(raw.len()).expect("secure JSON output allocation");
    let (mut in_string, mut escaped) = (false, false);
    for &b in raw.as_bytes() {
        if in_string {
            out.extend_from_slice(&[b]);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else if b == b'"' {
            in_string = true;
            out.extend_from_slice(&[b]);
        } else if !matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            out.extend_from_slice(&[b]);
        }
    }
    out
}
