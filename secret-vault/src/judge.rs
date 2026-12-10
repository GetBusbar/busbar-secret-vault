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
//! fields it holds. An empty or null field is refused, never resolved empty. Every read of a body wipes the
//! stack it used on every exit, so no piece of the secret the reader spilled there outlives the read.

use busbar_plugin_sdk::fail::{
    fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S},
    failed::{F_BUSY, F_INTERNAL, F_LIMIT, F_PROTOCOL, F_UPSTREAM},
    refused::{R_DENIED, R_INVALID, R_NOT_FOUND},
    Fail,
};
use busbar_plugin_sdk::secure::SecureVec;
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

/// What `take` makes of the material a read yielded, or the classified refusal; its text never carries the token
/// or the material. `take` is lent the material once: a plain string straight out of `body`, never copied here.
///
/// # Errors
/// REFUSED `R_NOT_FOUND`, `R_DENIED` or `R_INVALID`; FAILED `F_BUSY`, `F_UPSTREAM`, `F_LIMIT`, `F_PROTOCOL` or
/// `F_INTERNAL`.
pub(crate) fn judge<T>(
    vault_path: &str,
    field: &str,
    url: &str,
    status: u16,
    retry_after_s: Option<u64>,
    body: &[u8],
    take: impl FnOnce(&[u8]) -> T,
) -> Result<T, Fail> {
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
    if status == http::StatusCode::TOO_MANY_REQUESTS.as_u16() {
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
    let _wipe = StackWipe;
    extract(vault_path, field, body, take)
}

/// How many 4 KiB frames [`wipe_stack`] zeroes below a read of a reply body: sonic-rs's SIMD reader spills 16-
/// to 64-byte pieces of the body (the secret among them) into its own frames, and nothing clears a frame when
/// it returns. The engine measured that residue within 36 KiB of the caller for a flat document in an
/// unoptimised build and wipes 64 KiB plus 6 KiB per nesting level for its own secret JSON reads; the read
/// here walks `data`, `data`, `<field>` (three levels; a skipped value is walked without recursion), so 82 KiB.
const STACK_WIPE_FRAMES: usize = 21;

/// Wipes the stack below its owner when it drops: on a return, on a refusal and on an unwind alike.
struct StackWipe;

impl Drop for StackWipe {
    fn drop(&mut self) {
        wipe_stack(STACK_WIPE_FRAMES);
    }
}

/// Zero `frames` frames of 4 KiB, one below the other, below the caller. Each frame is observed after the
/// inner call, so none is elided or reused before it is written.
#[inline(never)]
fn wipe_stack(frames: usize) {
    let frame = [0_u8; 4096];
    std::hint::black_box(&frame);
    if frames > 1 {
        wipe_stack(frames - 1);
    }
    std::hint::black_box(&frame);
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

fn not_json(vault_path: &str, cause: &impl std::fmt::Display) -> Fail {
    Fail::failed_because(
        F_PROTOCOL,
        format!(
            "Vault response for path {vault_path:?} is not valid JSON: {}",
            crate::reference::plain(cause)
        ),
    )
}

/// `data.data.<field>` of the KV v2 body, lent to `take`.
fn extract<T>(
    vault_path: &str,
    field: &str,
    body: &[u8],
    take: impl FnOnce(&[u8]) -> T,
) -> Result<T, Fail> {
    // The body's first JSON value must be complete (structurally well-formed), so a cut-off reply never yields a
    // secret; after that a miss is structure. Input after that value is not judged, as 1.5.5's reader did not
    // (borrowed_json_tests).
    if let Err(e) = sonic_rs::get(body, std::iter::empty::<&str>()) {
        return Err(not_json(vault_path, &e));
    }
    let value = match sonic_rs::get(body, ["data", "data", field]) {
        Ok(v) => v,
        // Only a miss asks what was missing: `data.data` itself (not a KV v2 read), or the field in it.
        Err(e) => {
            return Err(match sonic_rs::get(body, ["data", "data"]) {
                Ok(data) if data.is_object() && e.is_not_found() => Fail::refused_because(
                    R_NOT_FOUND,
                    format!("Vault secret at path {vault_path:?} has no field {field:?}"),
                ),
                Ok(data) if data.is_object() => not_json(vault_path, &e),
                _ => not_kv2(vault_path),
            })
        }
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
    if !value.is_str() {
        let bytes = raw.as_bytes();
        if value.is_array() || value.is_object() {
            if let Some(compacted) = compact(bytes)? {
                return Ok(take(&compacted));
            }
        }
        return Ok(take(bytes));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.is_empty() {
        return Err(empty_or_null("EMPTY"));
    }
    if !inner.contains('\\') {
        return Ok(take(inner.as_bytes()));
    }
    // An escaped string is decoded into a wiped buffer the size of its JSON text (never longer than that text),
    // and lent from there: no parser-owned or plain-heap copy of the material is made.
    let mut decoded = SecureVec::zeroed(raw.len());
    let text: &str = sonic_rs::from_slice_borrowed(raw.as_bytes(), &mut decoded)
        .map_err(|e| not_json(vault_path, &e))?;
    Ok(take(text.as_bytes()))
}

fn compact_alloc_fail() -> Fail {
    Fail::failed_because(
        F_INTERNAL,
        "could not allocate secure buffer for JSON output",
    )
}

/// Remove insignificant whitespace from an array or object, retaining the original bytes when already compact.
fn compact(raw: &[u8]) -> Result<Option<SecureVec>, Fail> {
    let mut out: Option<SecureVec> = None;
    let mut start = 0;
    let (mut in_string, mut escaped) = (false, false);
    for (i, &b) in raw.iter().enumerate() {
        if !in_string && matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            if start < i {
                let buf = match &mut out {
                    Some(buf) => buf,
                    None => out.insert(
                        SecureVec::with_capacity(raw.len()).map_err(|_| compact_alloc_fail())?,
                    ),
                };
                buf.extend(&raw[start..i])
                    .map_err(|_| compact_alloc_fail())?;
            }
            start = i + 1;
        } else if escaped {
            escaped = false;
        } else if in_string && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            in_string = !in_string;
        }
    }
    if let Some(out) = &mut out {
        out.extend(&raw[start..])
            .map_err(|_| compact_alloc_fail())?;
    }
    Ok(out)
}

/// The lease Vault states for a successful read: the top-level `lease_duration` of the response, in seconds,
/// when it is a positive whole number. Vault writes `0` for a read that carries no lease (a KV v2 version is
/// not leased) and omits nothing, so `0`, a missing field, a negative, a fraction and a non-number all mean
/// "no lease stated": the answer then carries no `F_LEASE_S` fact and core applies its own TTL. Read only from
/// a body `judge` already accepted; the value is skipped in place, never copied.
pub(crate) fn lease_s(body: &[u8]) -> Option<u64> {
    // Finding `lease_duration` skips `data` and the secret in it with the same SIMD reader.
    let _wipe = StackWipe;
    let stated = sonic_rs::get(body, ["lease_duration"]).ok()?;
    if !stated.is_number() {
        return None;
    }
    match stated.as_raw_str().parse::<u64>() {
        Ok(0) | Err(_) => None,
        Ok(seconds) => Some(seconds),
    }
}
