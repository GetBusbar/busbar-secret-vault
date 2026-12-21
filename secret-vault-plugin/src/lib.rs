// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable cdylib wrapper exporting `busbar_secret_vault::PLUGIN` as `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_secret_vault::PLUGIN;

// `export!` expands `#[unsafe(no_mangle)]` inside the SDK macro, keeping this crate unsafe-free.
mod exported {
    busbar_plugin_sdk::export!(busbar_secret_vault::PLUGIN);
}
