//! The synced checkpoint: `synced_height` with the block locator stored beside it.

use dashcore::BlockHash;

use crate::test_utils::TestWalletContext;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
#[cfg(feature = "serde")]
use crate::wallet::metadata::WalletMetadata;
#[cfg(feature = "serde")]
use crate::wallet::ManagedWalletInfo;

fn locator(tip: u8) -> Vec<BlockHash> {
    (0..4).map(|step| BlockHash::from_byte_array([tip - step; 32])).collect()
}

#[test]
fn a_checkpoint_stores_its_height_and_locator_together() {
    let mut info = TestWalletContext::new_random().managed_wallet;
    assert!(info.synced_locator().is_empty(), "a new wallet has no locator");

    info.update_synced_checkpoint(120, locator(120));

    assert_eq!(info.synced_height(), 120);
    assert_eq!(info.synced_locator(), locator(120).as_slice());
}

#[test]
fn a_height_only_advance_clears_the_locator() {
    let mut info = TestWalletContext::new_random().managed_wallet;
    info.update_synced_checkpoint(120, locator(120));

    info.update_synced_height(130);

    assert_eq!(info.synced_height(), 130);
    assert!(info.synced_locator().is_empty(), "a locator for 120 must not stand beside 130");
}

/// Records written before the locator existed load with an empty one.
#[cfg(feature = "serde")]
#[test]
fn records_without_a_locator_load_with_an_empty_one() {
    let mut info = TestWalletContext::new_random().managed_wallet;
    info.update_synced_checkpoint(120, locator(120));

    let mut metadata = serde_json::to_value(&info.metadata).expect("serialize");
    metadata.as_object_mut().expect("object").remove("synced_locator").expect("the field");
    let metadata: WalletMetadata = serde_json::from_value(metadata).expect("deserialize");
    assert_eq!(metadata.synced_height, 120);
    assert!(metadata.synced_locator.is_empty());

    let mut info = ManagedWalletInfo::dummy(2);
    info.update_synced_checkpoint(120, locator(120));
    let mut json = serde_json::to_value(&info).expect("serialize");
    json["metadata"].as_object_mut().expect("object").remove("synced_locator").expect("the field");
    let restored: ManagedWalletInfo = serde_json::from_value(json).expect("deserialize");
    assert_eq!(restored.synced_height(), 120);
    assert!(restored.synced_locator().is_empty());
}

#[cfg(feature = "bincode")]
#[test]
fn a_locator_survives_a_bincode_round_trip() {
    let mut info = TestWalletContext::new_random().managed_wallet;
    info.update_synced_checkpoint(120, locator(120));

    let config = bincode::config::standard();
    let bytes = bincode::serde::encode_to_vec(&info, config).expect("encodes");
    let restored: ManagedWalletInfo =
        bincode::serde::decode_from_slice(&bytes, config).expect("decodes").0;

    assert_eq!(restored.synced_height(), 120);
    assert_eq!(restored.synced_locator(), locator(120).as_slice());
}
