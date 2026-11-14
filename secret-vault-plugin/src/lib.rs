// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Vault secret module as a droppable `kind: secret` plugin: the logic crate re-exported whole,
//! with its SDK door exported for the host loader.

#![forbid(unsafe_code)]

pub use busbar_secret_vault::{door, MACRO_DOOR};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro exports
/// `busbar_plugin_door` for the host loader.
#[cfg(feature = "dropped-in")]
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "boot: the export macro emits the one C-ABI entry the host loader dlopens"
)]
mod exported {
    busbar_contract::export_door!(busbar_secret_vault::door);
}
