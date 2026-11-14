// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: the framed request copy. A secret resolves at open or reload,
//! not per request, and the SDK request owns its bytes (wiped on drop), so the borrowed request is
//! copied once, here, outside the request-path marker.

use busbar_contract::abi::sdk::exchange as sdk;

use crate::Request;

/// The SDK request and its one sealed head field (`X-Vault-Token`) for `request`.
#[cold]
#[inline(never)]
pub(crate) fn frame(request: &Request) -> (sdk::Request, Vec<sdk::SealedField>) {
    let [(name, value)] = &request.fields;
    (
        sdk::Request {
            method: Vec::from(request.method.as_bytes()),
            target: Vec::from(request.target.as_bytes()),
            fields: Vec::new(),
            body: Vec::new(),
            timeout_ms: request.timeout_ms,
        },
        vec![(0, Vec::from(name.as_bytes()), value.field())],
    )
}
