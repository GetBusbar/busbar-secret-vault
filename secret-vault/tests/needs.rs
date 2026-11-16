// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Statement's needs, compared by their string CONTENTS (not lengths). Reading an `AbiStr`

use busbar_contract::abi::mechanism::rendering::{read, Read};

/// The actual linked door's Statement, as the host reads it: its rendering, read back (an absent
/// string reads as empty).
fn stated() -> Read {
    let rendering = busbar_plugin_test::rendering_of(busbar_secret_vault::door)
        .expect("the actual linked door states its Statement");
    read(&rendering).expect("the Statement rendering reads back")
}

#[test]
fn the_needs_name_the_transport_target_and_trust_by_content() {
    let needs = stated().needs;
    assert_eq!(needs.len(), 2);
    for n in &needs {
        assert_eq!(n.transport, "http");
        assert_eq!(n.target_from, "settings.addr");
    }
    assert_eq!(needs[0].trust_from, "", "the public-roots need");
    assert_eq!(needs[1].trust_from, "settings.ca_cert_pem");
}

#[test]
fn the_statement_names_the_plugin_and_its_one_secret_reference_by_content() {
    let stated = stated();
    assert_eq!(stated.name, "busbar-secret-vault");
    let refs = &stated.secret_refs;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0], "token");
}
