// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Vault secret source as a droppable `kind: secret` plugin: the logic crate's header, exported for the
//! host loader. Glue only (IF §7.7).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_secret_vault::PLUGIN;

/// The one exported symbol, `busbar_plugin`. `export!`'s `#[unsafe(no_mangle)]` is the only unsafe token a plugin
/// image carries (UNSAFE-MIN r3.1); it lives in the SDK macro, whose expansion rustc does not count against this
/// crate's `forbid(unsafe_code)`, so this crate writes none and needs no exemption (LR-168).
mod exported {
    busbar_plugin_abi::export!(busbar_secret_vault::PLUGIN);
}
