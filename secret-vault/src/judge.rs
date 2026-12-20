// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Judging one FETCH answer for a read of `field` at `vault_path` from `url`, in this order: 404, 401/403, 429,
//! 5xx, the body cap, 3xx (a redirect is never followed), unsolicited 206, any other non-2xx, then the JSON,
//! the KV v2 shape and the field. Core owns what a status means for retries and caching (IF §12.3); this module
//! only states the backend's facts (`FACT_BACKEND_STATUS`, `FACT_RETRY_AFTER_S`) on a FAILED answer.
//!
//! One single-pass iterative scan validates the response's first JSON value, locates `data.data.<field>`, and
//! captures the top-level `lease_duration` without heap-allocating error excerpts or key scratch. Only
//! `data.data.<field>` is decoded, into a wiped buffer; every other value is skipped in place and never copied.
//! A selected string is the material; a non-string value is written as its JSON text (1.5.5 printed the value
//! it parsed), compacted. No refusal carries the token, the material, the body or the names of the fields it
//! holds. An empty or null field is refused, never resolved empty. Every read of a body wipes the stack it used
//! on every exit, so no piece of the secret the reader spilled there outlives the read.

use busbar_plugin_sdk::fail::{
    fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S},
    failed::{F_BUSY, F_INTERNAL, F_LIMIT, F_PROTOCOL, F_UPSTREAM},
    refused::{R_DENIED, R_INVALID, R_NOT_FOUND},
    Fail,
};
use busbar_plugin_sdk::secure::SecureVec;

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
#[cfg(test)]
pub(crate) fn judge<T>(
    vault_path: &str,
    field: &str,
    url: &str,
    status: u16,
    retry_after_s: Option<u64>,
    body: &[u8],
    take: impl FnOnce(&[u8]) -> T,
) -> Result<T, Fail> {
    judge_with_lease(
        vault_path,
        field,
        url,
        status,
        retry_after_s,
        body,
        |value, _| take(value),
    )
}

/// Like [`judge`], but also supplies the top-level `lease_duration` (when positive) collected in the same
/// guarded response parse and stack wipe.
///
/// # Errors
/// REFUSED `R_NOT_FOUND`, `R_DENIED` or `R_INVALID`; FAILED `F_BUSY`, `F_UPSTREAM`, `F_LIMIT`, `F_PROTOCOL` or
/// `F_INTERNAL`.
pub(crate) fn judge_with_lease<T>(
    vault_path: &str,
    field: &str,
    url: &str,
    status: u16,
    retry_after_s: Option<u64>,
    body: &[u8],
    take: impl FnOnce(&[u8], Option<u64>) -> T,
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
    if status == http::StatusCode::PARTIAL_CONTENT.as_u16() {
        return Err(Fail::failed_because(
            F_PROTOCOL,
            format!(
                "Vault returned HTTP {} reading path {vault_path:?} ({url}): partial response cannot be \
                 trusted as a complete secret",
                status_text(status)
            ),
        )
        .with_fact(FACT_BACKEND_STATUS, u64::from(status)));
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

/// How many 4 KiB frames [`wipe_stack`] zeroes below a read of a reply body: the response scan and escaped
/// string decoder can spill pieces of the body (the secret among them) into their stack frames, and nothing
/// clears a frame when it returns. The engine measured that residue within 36 KiB of the caller for a flat
/// document in an unoptimised build and wipes 64 KiB plus 6 KiB per nesting level for its own secret JSON
/// reads; the read here walks `data`, `data`, `<field>` (three levels; container nesting is iterative), so 82 KiB.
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

/// Formats only static parser metadata (classification and 1-based position), never an input excerpt.
fn not_json(vault_path: &str, cause: &impl std::fmt::Display) -> Fail {
    Fail::failed_because(
        F_PROTOCOL,
        format!("Vault response for path {vault_path:?} is not valid JSON: {cause}"),
    )
}

/// Static parser error metadata: carries only a fixed reason and 1-based line/column, never response bytes.
#[derive(Clone, Copy, Debug)]
struct ScanError {
    reason: &'static str,
    line: usize,
    column: usize,
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at line {} column {}",
            self.reason, self.line, self.column
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    Null,
    Bool,
    Number,
    String { has_escape: bool },
    Array,
    Object,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Absent,
    NonObject,
    Object,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    None,
    RootData,
    RootLease,
    InnerData,
    Field,
}

impl Slot {
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::None)
    }
}

/// Inline bit-stack of open JSON containers (`true` = object, `false` = array). Stores up to 2,048 levels
/// on the stack with zero heap allocations and only container-kind bits if deeper nesting overflows.
struct BitStack {
    inline: [u64; 32],
    overflow: Vec<u64>,
    depth: usize,
}

impl BitStack {
    const INLINE_BITS: usize = 32 * 64;

    fn new() -> Self {
        Self {
            inline: [0; 32],
            overflow: Vec::new(),
            depth: 0,
        }
    }

    fn push(&mut self, is_object: bool) {
        let idx = self.depth;
        let bit = 1_u64 << (idx & 63);
        if idx < Self::INLINE_BITS {
            let word = &mut self.inline[idx >> 6];
            if is_object {
                *word |= bit;
            } else {
                *word &= !bit;
            }
        } else {
            let off = (idx - Self::INLINE_BITS) >> 6;
            if off >= self.overflow.len() {
                self.overflow.push(0);
            }
            let word = &mut self.overflow[off];
            if is_object {
                *word |= bit;
            } else {
                *word &= !bit;
            }
        }
        self.depth += 1;
    }

    fn top(&self) -> Option<bool> {
        let idx = self.depth.checked_sub(1)?;
        let bit = 1_u64 << (idx & 63);
        let word = if idx < Self::INLINE_BITS {
            self.inline[idx >> 6]
        } else {
            self.overflow[(idx - Self::INLINE_BITS) >> 6]
        };
        Some((word & bit) != 0)
    }

    fn pop(&mut self) -> Option<usize> {
        self.depth = self.depth.checked_sub(1)?;
        Some(self.depth)
    }
}

struct Scanned<'a> {
    has_data_data: bool,
    selected: Option<(ValueKind, &'a [u8])>,
    lease_s: Option<u64>,
}

struct Scanner<'a> {
    body: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn new(body: &'a [u8]) -> Self {
        Self { body, pos: 0 }
    }

    #[cold]
    fn err(&self, reason: &'static str) -> ScanError {
        let mut line = 1_usize;
        let mut column = 1_usize;
        for &b in &self.body[..self.pos.min(self.body.len())] {
            if b == b'\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        ScanError {
            reason,
            line,
            column,
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.body.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    /// Selected containers retain their raw strings, so validate their Unicode escapes here.
    /// Selected scalar strings are decoded later. Skipped fields keep checked-skip semantics.
    fn scan_string(&mut self, validate_unicode: bool) -> Result<(usize, usize, bool), ScanError> {
        let start = self.pos;
        if self.body.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected JSON string"));
        }
        self.pos += 1;
        let mut has_escape = false;
        while let Some(&b) = self.body.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok((start, self.pos, has_escape));
                }
                b'\\' => {
                    has_escape = true;
                    self.pos += 1;
                    match self.body.get(self.pos) {
                        Some(b'u') if validate_unicode => {
                            let (_, len) = unicode_escape(&self.body[self.pos + 1..])
                                .ok_or_else(|| self.err("invalid Unicode escape in JSON string"))?;
                            self.pos += 1 + len;
                        }
                        Some(b'u') => {
                            if self.body.len() - self.pos < 6 {
                                return Err(self.err("unexpected end of JSON"));
                            }
                            self.pos += 5;
                        }
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.pos += 1;
                        }
                        Some(_) => return Err(self.err("invalid escape in JSON string")),
                        None => return Err(self.err("unexpected end of JSON")),
                    }
                }
                0..=0x1f => return Err(self.err("control character in JSON string")),
                _ => self.pos += 1,
            }
        }
        Err(self.err("unexpected end of JSON"))
    }

    fn scan_number(&mut self) -> Result<(usize, usize), ScanError> {
        let start = self.pos;
        if self.body.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.body.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                    return Err(self.err("invalid JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }
        if self.body.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err("invalid JSON number"));
            }
            while matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.body.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.body.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err("invalid JSON number"));
            }
            while matches!(self.body.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok((start, self.pos))
    }

    fn scan_literal(&mut self, lit: &[u8]) -> Result<(usize, usize), ScanError> {
        let start = self.pos;
        for (i, &expected) in lit.iter().enumerate() {
            match self.body.get(start + i) {
                Some(&b) if b == expected => {}
                Some(_) => {
                    self.pos = start + i;
                    return Err(self.err("invalid JSON syntax"));
                }
                None => {
                    self.pos = self.body.len();
                    return Err(self.err("unexpected end of JSON"));
                }
            }
        }
        let end = start + lit.len();
        self.pos = end;
        Ok((start, end))
    }
}

fn hex_nibble(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b - b'0')),
        b'a'..=b'f' => Some(u16::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(b - b'A' + 10)),
        _ => None,
    }
}

fn hex_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    Some(
        (hex_nibble(bytes[0])? << 12)
            | (hex_nibble(bytes[1])? << 8)
            | (hex_nibble(bytes[2])? << 4)
            | hex_nibble(bytes[3])?,
    )
}

/// Decode the bytes after `\u`, including a required low surrogate, and report bytes consumed.
fn unicode_escape(bytes: &[u8]) -> Option<(char, usize)> {
    let first = hex_u16(bytes)?;
    if !(0xD800..=0xDBFF).contains(&first) {
        // char::from_u32 also rejects a lone low surrogate.
        return Some((char::from_u32(u32::from(first))?, 4));
    }
    let second = hex_u16(bytes[4..].strip_prefix(b"\\u")?)?;
    if !(0xDC00..=0xDFFF).contains(&second) {
        return None;
    }
    let cp = 0x1_0000 + (((u32::from(first) - 0xD800) << 10) | (u32::from(second) - 0xDC00));
    Some((char::from_u32(cp)?, 10))
}

/// Compares a JSON-quoted key token against `target` without allocating, decoding escapes on the fly.
/// Returns `false` if an unrelated escaped key contains an invalid `\u` sequence or lone surrogate.
fn json_key_eq(raw_quoted: &[u8], has_escape: bool, target: &str) -> bool {
    let inner = &raw_quoted[1..raw_quoted.len() - 1];
    let want = target.as_bytes();
    if !has_escape {
        return inner == want;
    }
    let mut i = 0;
    let mut t = 0;
    while i < inner.len() {
        let b = inner[i];
        if b != b'\\' {
            if want.get(t) != Some(&b) {
                return false;
            }
            i += 1;
            t += 1;
            continue;
        }
        i += 1;
        let Some(&esc) = inner.get(i) else {
            return false;
        };
        if esc == b'u' {
            let Some((ch, len)) = unicode_escape(&inner[i + 1..]) else {
                return false;
            };
            i += 1 + len;
            let mut utf8 = [0_u8; 4];
            let encoded = ch.encode_utf8(&mut utf8).as_bytes();
            if want.get(t..t + encoded.len()) != Some(encoded) {
                return false;
            }
            t += encoded.len();
        } else {
            let decoded = match esc {
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                b'b' => 0x08,
                b'f' => 0x0c,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                _ => return false,
            };
            if want.get(t) != Some(&decoded) {
                return false;
            }
            i += 1;
            t += 1;
        }
    }
    t == want.len()
}

fn parse_positive_lease(raw: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(raw).ok()?;
    match text.parse::<u64>() {
        Ok(0) | Err(_) => None,
        Ok(seconds) => Some(seconds),
    }
}

struct ScanState<'a> {
    stack: BitStack,
    data_state: Seen,
    in_data: bool,
    inner_data_state: Seen,
    in_inner_data: bool,
    selected: Option<(ValueKind, &'a [u8])>,
    capturing_field: Option<(usize, usize, ValueKind)>,
    lease_seen: bool,
    lease_s: Option<u64>,
}

impl<'a> ScanState<'a> {
    fn new() -> Self {
        Self {
            stack: BitStack::new(),
            data_state: Seen::Absent,
            in_data: false,
            inner_data_state: Seen::Absent,
            in_inner_data: false,
            selected: None,
            capturing_field: None,
            lease_seen: false,
            lease_s: None,
        }
    }

    fn read_member_key(&self, s: &mut Scanner<'a>, field: Option<&str>) -> Result<Slot, ScanError> {
        let (k_start, k_end, has_escape) = s.scan_string(self.capturing_field.is_some())?;
        let raw_key = &s.body[k_start..k_end];
        s.skip_ws();
        if s.body.get(s.pos) != Some(&b':') {
            return Err(if s.pos >= s.body.len() {
                s.err("unexpected end of JSON")
            } else {
                s.err("expected ':' after object key")
            });
        }
        s.pos += 1;
        let field_captured = self.selected.is_some() || self.capturing_field.is_some();
        let slot = match self.stack.depth {
            1 => {
                if self.data_state == Seen::Absent && json_key_eq(raw_key, has_escape, "data") {
                    Slot::RootData
                } else if !self.lease_seen && json_key_eq(raw_key, has_escape, "lease_duration") {
                    Slot::RootLease
                } else {
                    Slot::None
                }
            }
            2 if self.in_data && self.inner_data_state == Seen::Absent => {
                if json_key_eq(raw_key, has_escape, "data") {
                    Slot::InnerData
                } else {
                    Slot::None
                }
            }
            3 if self.in_inner_data && !field_captured => {
                if field.is_some_and(|name| json_key_eq(raw_key, has_escape, name)) {
                    Slot::Field
                } else {
                    Slot::None
                }
            }
            _ => Slot::None,
        };
        Ok(slot)
    }

    fn close_container(&mut self, body: &'a [u8], end_pos: usize) {
        if let Some(new_depth) = self.stack.pop() {
            if new_depth == 1 && self.in_data {
                self.in_data = false;
            } else if new_depth == 2 && self.in_inner_data {
                self.in_inner_data = false;
            }
            if let Some((cap_depth, start, kind)) = self.capturing_field {
                if new_depth == cap_depth {
                    self.selected = Some((kind, &body[start..end_pos]));
                    self.capturing_field = None;
                }
            }
        }
    }

    fn record_scalar(&mut self, slot: Slot, kind: ValueKind, raw: &'a [u8]) {
        match slot {
            Slot::RootData => self.data_state = Seen::NonObject,
            Slot::RootLease => {
                self.lease_seen = true;
                if kind == ValueKind::Number {
                    self.lease_s = parse_positive_lease(raw);
                }
            }
            Slot::InnerData => self.inner_data_state = Seen::NonObject,
            Slot::Field => self.selected = Some((kind, raw)),
            Slot::None => {}
        }
    }
}

/// Validates the first complete JSON value in `body` in one iterative pass while collecting the first
/// `data.data.<field>` token and the first top-level `lease_duration`. Trailing bytes after the first
/// complete JSON value are ignored, matching the checked-skip response contract.
fn scan_response<'a>(body: &'a [u8], field: Option<&str>) -> Result<Scanned<'a>, ScanError> {
    let mut s = Scanner::new(body);
    let mut st = ScanState::new();
    let mut pending = Slot::None;
    let mut expect_value = true;

    loop {
        if expect_value {
            s.skip_ws();
            let val_start = s.pos;
            match s.body.get(s.pos) {
                Some(b'{') => {
                    s.pos += 1;
                    let opening_depth = st.stack.depth;
                    match pending.take() {
                        Slot::RootData => {
                            st.data_state = Seen::Object;
                            st.in_data = true;
                        }
                        Slot::RootLease => st.lease_seen = true,
                        Slot::InnerData => {
                            st.inner_data_state = Seen::Object;
                            st.in_inner_data = true;
                        }
                        Slot::Field => {
                            st.capturing_field =
                                Some((opening_depth, val_start, ValueKind::Object));
                        }
                        Slot::None => {}
                    }
                    st.stack.push(true);
                    s.skip_ws();
                    if s.body.get(s.pos) == Some(&b'}') {
                        s.pos += 1;
                        st.close_container(body, s.pos);
                        expect_value = false;
                    } else {
                        pending = st.read_member_key(&mut s, field)?;
                    }
                }
                Some(b'[') => {
                    s.pos += 1;
                    let opening_depth = st.stack.depth;
                    match pending.take() {
                        Slot::RootData => st.data_state = Seen::NonObject,
                        Slot::RootLease => st.lease_seen = true,
                        Slot::InnerData => st.inner_data_state = Seen::NonObject,
                        Slot::Field => {
                            st.capturing_field = Some((opening_depth, val_start, ValueKind::Array));
                        }
                        Slot::None => {}
                    }
                    st.stack.push(false);
                    s.skip_ws();
                    if s.body.get(s.pos) == Some(&b']') {
                        s.pos += 1;
                        st.close_container(body, s.pos);
                        expect_value = false;
                    }
                }
                Some(b'"') => {
                    let (start, end, has_escape) = s.scan_string(st.capturing_field.is_some())?;
                    st.record_scalar(
                        pending.take(),
                        ValueKind::String { has_escape },
                        &body[start..end],
                    );
                    expect_value = false;
                }
                Some(b'n') => {
                    let (start, end) = s.scan_literal(b"null")?;
                    st.record_scalar(pending.take(), ValueKind::Null, &body[start..end]);
                    expect_value = false;
                }
                Some(b't') => {
                    let (start, end) = s.scan_literal(b"true")?;
                    st.record_scalar(pending.take(), ValueKind::Bool, &body[start..end]);
                    expect_value = false;
                }
                Some(b'f') => {
                    let (start, end) = s.scan_literal(b"false")?;
                    st.record_scalar(pending.take(), ValueKind::Bool, &body[start..end]);
                    expect_value = false;
                }
                Some(b'-' | b'0'..=b'9') => {
                    let (start, end) = s.scan_number()?;
                    st.record_scalar(pending.take(), ValueKind::Number, &body[start..end]);
                    expect_value = false;
                }
                Some(_) => return Err(s.err("invalid JSON syntax")),
                None => return Err(s.err("unexpected end of JSON")),
            }
        } else {
            let Some(in_obj) = st.stack.top() else {
                break;
            };
            s.skip_ws();
            match (in_obj, s.body.get(s.pos)) {
                (true, Some(b',')) => {
                    s.pos += 1;
                    s.skip_ws();
                    pending = st.read_member_key(&mut s, field)?;
                    expect_value = true;
                }
                (true, Some(b'}')) => {
                    s.pos += 1;
                    st.close_container(body, s.pos);
                }
                (false, Some(b',')) => {
                    s.pos += 1;
                    expect_value = true;
                }
                (false, Some(b']')) => {
                    s.pos += 1;
                    st.close_container(body, s.pos);
                }
                (_, None) => return Err(s.err("unexpected end of JSON")),
                (_, Some(_)) => return Err(s.err("invalid JSON syntax")),
            }
        }
    }

    if let Err(err) = std::str::from_utf8(&body[..s.pos]) {
        s.pos = err.valid_up_to();
        return Err(s.err("invalid UTF-8 in JSON"));
    }

    Ok(Scanned {
        has_data_data: st.data_state == Seen::Object && st.inner_data_state == Seen::Object,
        selected: st.selected,
        lease_s: st.lease_s,
    })
}

/// `data.data.<field>` and top-level `lease_duration` of the KV v2 body, lent to `take`.
fn extract<T>(
    vault_path: &str,
    field: &str,
    body: &[u8],
    take: impl FnOnce(&[u8], Option<u64>) -> T,
) -> Result<T, Fail> {
    let scanned = scan_response(body, Some(field)).map_err(|e| not_json(vault_path, &e))?;
    if !scanned.has_data_data {
        return Err(not_kv2(vault_path));
    }
    let Some((kind, raw)) = scanned.selected else {
        return Err(Fail::refused_because(
            R_NOT_FOUND,
            format!("Vault secret at path {vault_path:?} has no field {field:?}"),
        ));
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
    if kind == ValueKind::Null {
        return Err(empty_or_null("null"));
    }
    let ValueKind::String { has_escape } = kind else {
        if matches!(kind, ValueKind::Array | ValueKind::Object) {
            if let Some(compacted) = compact(raw)? {
                return Ok(take(&compacted, scanned.lease_s));
            }
        }
        return Ok(take(raw, scanned.lease_s));
    };
    let inner = &raw[1..raw.len() - 1];
    if inner.is_empty() {
        return Err(empty_or_null("EMPTY"));
    }
    if !has_escape {
        return Ok(take(inner, scanned.lease_s));
    }
    // An escaped string is decoded into a wiped buffer the size of its JSON text (never longer than that text),
    // and lent from there: no parser-owned or plain-heap copy of the material is made.
    let mut decoded = SecureVec::zeroed(raw.len());
    let text: &str = sonic_rs::from_slice_borrowed(raw, &mut decoded)
        .map_err(|_| not_json(vault_path, &"invalid JSON string escape"))?;
    Ok(take(text.as_bytes(), scanned.lease_s))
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
/// "no lease stated": the answer then carries no `F_LEASE_S` fact and core applies its own TTL.
#[cfg(test)]
pub(crate) fn lease_s(body: &[u8]) -> Option<u64> {
    let _wipe = StackWipe;
    scan_response(body, None).ok()?.lease_s
}
