// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Vault secret source as a droppable `kind: secret` plugin: the logic crate's header, exported for the
//! host loader. Glue only (IF §7.7).

#![deny(unsafe_code)]

pub use busbar_secret_vault::PLUGIN;

/// The one exported symbol, `busbar_plugin`. `export!`'s `#[unsafe(no_mangle)]` is the only unsafe token a plugin
/// image carries (UNSAFE-MIN r3.1); it lives in the macro, so this crate writes none.
#[allow(
    unsafe_code,
    reason = "export! expands the one #[unsafe(no_mangle)] symbol (UNSAFE-MIN r3.1); no unsafe is written here"
)]
mod exported {
    busbar_plugin_abi::export!(busbar_secret_vault::PLUGIN);
}
