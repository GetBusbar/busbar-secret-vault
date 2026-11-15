// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_loader::dispatch::kinds::secret::Secret;
use busbar_plugin_loader::dispatch::{
    load_dropped, load_linked, Bind, ConnTable, Dispatcher, LinkedRow, NoSink,
};
use busbar_plugin_test::{Host, Image, Mutant, Refused};
use std::sync::Arc;
fn bind(d: &Dispatcher) -> Bind {
    Bind {
        instance: Arc::from("vault-metadata"),
        max_inflight_cap: 64,
        sink: Arc::new(NoSink),
        dispatcher: d.adopter(),
        conns: ConnTable::Probe,
    }
}
// These negative inputs retain this product's actual Statement and operation table. Only the
// numerical ABI/layout declaration or version string is changed; no plugin behavior is copied.
// Each is a `Mutant` of the actual door (SDK-SAFE-TEST-HOST 3.4): nothing is forged by hand.
fn metadata_door() -> Mutant {
    Mutant::of(busbar_secret_vault::door)
}

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// Why the facade's host refused to load `image` through the loader's real admission (`None`: it
/// loaded). An `Image::mutant` is admitted as a linked row whose Statement is first rendered from
/// the forged door itself, the rendering the pack takes, so its refusal is the pack's; the facade
/// has no row rendering a mutant alone.
fn load_refusal(
    host: &Host,
    image: Image<Secret>,
) -> Option<busbar_plugin_loader::dispatch::LoadError> {
    match host.open(image, "vault-metadata", b"{}").err() {
        Some(Refused::Load(refused)) => Some(refused),
        _ => None,
    }
}

fn metadata_image() -> std::path::PathBuf {
    let image = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
            .expect("BUSBAR_PLUGIN_CDYLIB must name the freshly built actual image"),
    );
    assert!(image.is_absolute() && image.is_file());
    image
}

#[test]
fn the_actual_kind_abi_is_checked_by_pack_linked_and_dropped_origins() {
    use busbar_plugin_loader::dispatch::LoadError;
    let kind = busbar_contract::abi::mechanism::KindCode::Secret;
    let host = kind.abi_version();
    assert_eq!(busbar_secret_vault::door().parts().kind_abi, host);
    let d = Dispatcher::new(
        Default::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let h = self::host();
    let honest = LinkedRow::of(busbar_secret_vault::door).expect("actual Statement");
    let _ = load_linked::<Secret>(&honest, bind(&d)).expect("honest linked twin");
    let _ = load_dropped::<Secret>(&metadata_image(), &honest.statement, bind(&d))
        .expect("honest dropped twin");
    for (door, abi) in [
        (
            Image::<Secret>::mutant(metadata_door().kind_abi(host + 1)),
            host + 1,
        ),
        (
            Image::<Secret>::mutant(metadata_door().kind_abi(host.wrapping_sub(1))),
            host.wrapping_sub(1),
        ),
    ] {
        let want = LoadError::KindAbi {
            kind,
            door: abi,
            host,
        };
        let packed = load_refusal(&h, door.clone()).expect("pack refuses another ABI");
        assert_eq!(packed, want);
        let linked = load_refusal(&h, door).expect("linked refuses another ABI");
        assert_eq!(linked, want);
        assert!(linked.to_string().contains("rebuild"));
        let mut statement = honest.statement.clone();
        let at = busbar_contract::abi::mechanism::rendering::RENDERING_MAGIC.len() + 8;
        statement[at..at + 4].copy_from_slice(&abi.to_le_bytes());
        assert_eq!(
            load_dropped::<Secret>(&metadata_image(), &statement, bind(&d))
                .map(|_| ())
                .err(),
            Some(LoadError::ManifestKindAbi { stated: abi, host })
        );
    }
}

#[test]
fn the_actual_kind_layout_is_checked_under_honest_and_own_rows() {
    use busbar_plugin_loader::dispatch::LoadError;
    let kind = busbar_contract::abi::mechanism::KindCode::Secret;
    let host = kind.layout_fingerprint();
    assert_eq!(busbar_secret_vault::door().parts().layout, host);
    let d = Dispatcher::new(
        Default::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let h = self::host();
    let honest = LinkedRow::of(busbar_secret_vault::door).unwrap();
    let _ = load_linked::<Secret>(&honest, bind(&d)).unwrap();
    let _ = load_dropped::<Secret>(&metadata_image(), &honest.statement, bind(&d)).unwrap();
    for (door, stated) in [
        (metadata_door().layout(host ^ 1), host ^ 1),
        (metadata_door().layout(0), 0),
    ] {
        let raw = Image::<Secret>::mutant(door);
        let refusal = load_refusal(&h, raw.clone()).expect("pack refuses incompatible layout");
        let LoadError::KindLayout {
            kind: named,
            stated: said,
            host: read,
            ..
        } = &refusal
        else {
            panic!("{refusal:?}")
        };
        assert_eq!((*named, *said, *read), (kind, stated, host));
        assert!(refusal
            .to_string()
            .contains("rebuild against this busbar-contract"));
        // The forged door under the actual door's honest Statement.
        let row = Image::<Secret>::mutant_as(door, busbar_secret_vault::door);
        assert_eq!(load_refusal(&h, row), Some(refusal.clone()));
        // The forged door under its own rendered Statement.
        assert_eq!(load_refusal(&h, raw), Some(refusal));
    }
}

#[test]
fn the_actual_statement_matches_each_row_manifest_and_restated_version() {
    use busbar_plugin_loader::dispatch::LoadError;
    let d = Dispatcher::new(
        Default::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let honest = LinkedRow::of(busbar_secret_vault::door).unwrap();
    let _ = load_linked::<Secret>(&honest, bind(&d)).unwrap();
    let _ = load_dropped::<Secret>(&metadata_image(), &honest.statement, bind(&d)).unwrap();
    let mut changed = honest.statement.clone();
    let version = busbar_contract::abi::mechanism::rendering::read(&changed)
        .unwrap()
        .version;
    let at = changed
        .windows(version.len())
        .position(|bytes| bytes == version.as_bytes())
        .unwrap();
    changed[at + version.len() - 1] ^= 1;
    let read = busbar_contract::abi::mechanism::rendering::read(&changed)
        .expect("metadata mismatch must remain a valid rendering");
    assert_ne!(read.version, version);
    let row = LinkedRow {
        statement: changed.clone(),
        door: honest.door,
    };
    assert_eq!(
        load_linked::<Secret>(&row, bind(&d)).map(|_| ()).err(),
        Some(LoadError::StatementMismatch)
    );
    assert_eq!(
        load_dropped::<Secret>(&metadata_image(), &changed, bind(&d))
            .map(|_| ())
            .err(),
        Some(LoadError::StatementMismatch)
    );
    // The actual door restating its version, under the actual door's honest Statement.
    let row = Image::<Secret>::mutant_as(
        metadata_door().version("0.0.0-conformance-restated"),
        busbar_secret_vault::door,
    );
    assert_eq!(
        load_refusal(&host(), row),
        Some(LoadError::StatementMismatch)
    );
}

fn other_kind_is_refused<K: busbar_plugin_loader::dispatch::Kind>() {
    use busbar_plugin_loader::dispatch::LoadError;
    let d = Dispatcher::new(
        Default::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let row = LinkedRow::of(busbar_secret_vault::door).unwrap();
    let want = LoadError::ManifestKind {
        stated: busbar_contract::abi::mechanism::KindCode::Secret,
        want: K::CODE,
    };
    assert_eq!(
        load_linked::<K>(&row, bind(&d)).map(|_| ()).err(),
        Some(want.clone())
    );
    assert_eq!(
        load_dropped::<K>(&metadata_image(), &row.statement, bind(&d))
            .map(|_| ())
            .err(),
        Some(want)
    );
}

#[test]
fn the_actual_image_is_refused_as_every_other_kind_through_both_origins() {
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::auth::Auth>();
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::export::Export>();
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::hook::Hook>();
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::plane::Plane>();
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4>();
    other_kind_is_refused::<busbar_plugin_loader::dispatch::kinds::transport::Transport>();
}

#[test]
fn the_actual_dropped_image_is_physically_distinct_from_the_linked_image() {
    let (door, ops) =
        busbar_plugin_loader::dispatch::load::door_addresses_of_library(&metadata_image())
            .unwrap()
            .unwrap();
    let linked = busbar_secret_vault::door();
    assert_ne!(door, std::ptr::from_ref(linked) as usize);
    assert_ne!(ops, linked.parts().ops as usize);
}
