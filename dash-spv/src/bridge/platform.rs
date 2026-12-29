//! The dashcore shapes Platform's queries return, filled from base-sdk's values (SB0 §5.5).
//!
//! `DashSpvClient::latest_masternode_list` returns a dashcore [`MasternodeList`] and
//! `get_quorum_at_height` a [`QualifiedQuorumEntry`] (Platform's `spv/runtime.rs`). Their values
//! come from base-sdk's list entries ([`SimplifiedMnListEntry`]) and commitments
//! ([`Commitment`]), through Core's serialization of each, plus what the wire does not carry:
//! the list's height and roots, and each quorum's verification status and ChainLock signature.
//! Entry and commitment hashes are computed as dashcore computes them, so a filled shape equals
//! the one dashcore builds from the same message.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::primitives::Tx;
use dash_evo::sml::SmlEntry;
use dash_mnlist::{ListView, QuorumState};
use dash_num::Hash256;
use dash_p2p_core::SimplifiedMnListEntry;
use dash_params::LlmqType;
use dash_primitives::{BlockHash, Commitment, QuorumHash};
use dash_types::Numeric as _;
use dashcore::consensus::serialize;
use dashcore::hash_types::{MerkleRootMasternodeList, MerkleRootQuorums};
use dashcore::sml::llmq_entry_verification::{
    LLMQEntryVerificationSkipStatus, LLMQEntryVerificationStatus,
};
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::masternode_list_entry::qualified_masternode_list_entry::QualifiedMasternodeListEntry;
use dashcore::sml::masternode_list_entry::MasternodeListEntry;
use dashcore::sml::quorum_entry::qualified_quorum_entry::{
    QualifiedQuorumEntry, VerifyingChainLockSignaturesType,
};
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::transaction::special_transaction::quorum_commitment::QuorumEntry;
use dashcore::transaction::special_transaction::TransactionPayload;
use dashcore::Transaction;

use super::headers::block_hash_from_base;
use super::{decode_all, decode_dashcore, from_base, to_base, BridgeError};

/// A list entry as dashcore's [`QualifiedMasternodeListEntry`], with its entry hash.
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses the entry base-sdk wrote.
pub fn masternode_list_entry(
    entry: &SimplifiedMnListEntry,
) -> Result<QualifiedMasternodeListEntry, BridgeError> {
    // Entries carry their version on the wire from protocol 70228, the layout dashcore reads.
    let mut bytes = Vec::new();
    entry.encode_as(&mut bytes, true);
    decode_dashcore::<MasternodeListEntry>("smlentry", &bytes).map(Into::into)
}

/// base-sdk's list entry for a dashcore one, with its version (the layout from protocol 70228).
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses the entry dashcore wrote.
pub fn masternode_list_entry_to_base(
    entry: &MasternodeListEntry,
) -> Result<SimplifiedMnListEntry, BridgeError> {
    decode_all("smlentry", &serialize(entry), |cursor| {
        SimplifiedMnListEntry::decode_as(cursor, true)
    })
}

/// base-sdk's commitment for a dashcore quorum entry.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses the commitment dashcore wrote.
pub fn quorum_entry_to_base(entry: &QuorumEntry) -> Result<Commitment, BridgeError> {
    to_base("qfcommit", entry)
}

/// base-sdk's quorum type and hash for dashcore's: the same type byte and the same 32 bytes.
pub fn quorum_id_to_base(
    llmq_type: LLMQType,
    quorum_hash: &dashcore::QuorumHash,
) -> (LlmqType, QuorumHash) {
    (LlmqType::from_base(llmq_type.index()), QuorumHash::from(quorum_hash.to_byte_array()))
}

/// A commitment as dashcore's [`QualifiedQuorumEntry`], the shape `get_quorum_at_height`
/// returns, with its commitment and entry hashes and the status and ChainLock signature its
/// caller verified.
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses the commitment base-sdk wrote.
pub fn quorum_entry(
    commitment: &Commitment,
    verified: LLMQEntryVerificationStatus,
    verifying_chain_lock_signature: Option<VerifyingChainLockSignaturesType>,
) -> Result<QualifiedQuorumEntry, BridgeError> {
    let entry: QuorumEntry = from_base("qfcommit", commitment)?;
    Ok(QualifiedQuorumEntry {
        verified,
        verifying_chain_lock_signature,
        ..entry.into()
    })
}

/// The list at `block_hash` as dashcore's [`MasternodeList`], the shape
/// `latest_masternode_list` returns, from its entries and its quorums ([`quorum_entry`]).
///
/// # Errors
///
/// The first entry's error from [`masternode_list_entry`].
pub fn masternode_list<'a>(
    block_hash: &BlockHash,
    known_height: u32,
    masternode_merkle_root: Option<Hash256>,
    llmq_merkle_root: Option<Hash256>,
    entries: impl IntoIterator<Item = &'a SimplifiedMnListEntry>,
    quorums: impl IntoIterator<Item = QualifiedQuorumEntry>,
) -> Result<MasternodeList, BridgeError> {
    let entries = entries.into_iter().map(masternode_list_entry).collect::<Result<Vec<_>, _>>()?;
    Ok(filled_list(
        block_hash,
        known_height,
        masternode_merkle_root
            .map(|root| MerkleRootMasternodeList::from_byte_array(root.to_lendian())),
        llmq_merkle_root.map(|root| MerkleRootQuorums::from_byte_array(root.to_lendian())),
        entries,
        quorums,
    ))
}

/// A list quorum's state as dashcore's status: `Verified` stays `Verified`, `Skipped` is
/// `Skipped(NotMarkedForVerification)`, and every other state, or none, is `Unknown`. Only a
/// `Verified` entry is fit to serve a key.
pub fn quorum_status(state: Option<&QuorumState>) -> LLMQEntryVerificationStatus {
    match state {
        Some(QuorumState::Verified(_)) => LLMQEntryVerificationStatus::Verified,
        Some(QuorumState::Skipped) => LLMQEntryVerificationStatus::Skipped(
            LLMQEntryVerificationSkipStatus::NotMarkedForVerification,
        ),
        _ => LLMQEntryVerificationStatus::Unknown,
    }
}

/// A coinbase's CbTx payload as dashcore's [`CoinbasePayload`], decoded by dashcore from the
/// transaction's serialization.
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses the transaction, or it carries no CbTx.
pub fn coinbase_payload(tx: &Tx) -> Result<CoinbasePayload, BridgeError> {
    let tx: Transaction = from_base("tx", tx.raw())?;
    match tx.special_transaction_payload {
        Some(TransactionPayload::CoinbasePayloadType(cbtx)) => Ok(cbtx),
        _ => Err(BridgeError::FromBase {
            kind: "cbtx",
            reason: "not a coinbase special transaction".into(),
        }),
    }
}

/// The masternode owner's list as dashcore's [`MasternodeList`]: its entries, its quorums with
/// [`quorum_status`] and no ChainLock signature, and the roots of the coinbase the engine proved
/// for it, both `None` without one or when dashcore can't read it as a CbTx (`merkleRootQuorums`
/// also below CbTx version 2).
///
/// # Errors
///
/// The first entry's or quorum's error.
pub fn list_view(view: &ListView) -> Result<MasternodeList, BridgeError> {
    let cbtx = view.coinbase.as_deref().and_then(|tx| {
        coinbase_payload(tx)
            .inspect_err(|e| tracing::warn!("the list's coinbase does not cross, no roots: {e}"))
            .ok()
    });
    let entries = view.sml.entries().iter().map(sml_entry).collect::<Result<Vec<_>, _>>()?;
    let quorums = view
        .quorums
        .iter()
        .map(|(commitment, state)| quorum_entry(commitment, quorum_status(state.as_ref()), None))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(filled_list(
        &view.block_hash,
        view.height,
        cbtx.as_ref().map(|cbtx| cbtx.merkle_root_masternode_list),
        cbtx.as_ref().filter(|cbtx| cbtx.version >= 2).map(|cbtx| cbtx.merkle_root_quorums),
        entries,
        quorums,
    ))
}

/// dash-evo's list entry as dashcore's, from its wire layout with its version.
fn sml_entry(entry: &SmlEntry) -> Result<QualifiedMasternodeListEntry, BridgeError> {
    let mut bytes = entry.version.to_le_bytes().to_vec();
    entry.write_hashed(&mut bytes);
    decode_dashcore::<MasternodeListEntry>("smlentry", &bytes).map(Into::into)
}

fn filled_list(
    block_hash: &BlockHash,
    known_height: u32,
    masternode_merkle_root: Option<MerkleRootMasternodeList>,
    llmq_merkle_root: Option<MerkleRootQuorums>,
    entries: Vec<QualifiedMasternodeListEntry>,
    quorums: impl IntoIterator<Item = QualifiedQuorumEntry>,
) -> MasternodeList {
    let mut masternodes = BTreeMap::new();
    for entry in entries {
        // dashcore keys its map by the reversed proRegTxHash.
        masternodes.insert(entry.masternode_list_entry.pro_reg_tx_hash.reverse(), Arc::new(entry));
    }
    let mut quorum_map: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for quorum in quorums {
        quorum_map
            .entry(quorum.quorum_entry.llmq_type)
            .or_default()
            .insert(quorum.quorum_entry.quorum_hash, Arc::new(quorum));
    }
    MasternodeList {
        block_hash: block_hash_from_base(block_hash),
        known_height,
        masternode_merkle_root,
        llmq_merkle_root,
        masternodes: masternodes.into(),
        quorums: quorum_map.into(),
    }
}

#[cfg(test)]
mod tests {
    use dash_types::codec::BaseCodec as _;
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::consensus::deserialize;
    use dashcore::network::message_sml::MnListDiff as CoreMnListDiff;
    use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationSkipStatus;
    use dashcore::Network;

    use dash_dml::codec::core_disk::decode_list_s3;
    use dash_mnlist::{
        replay_rotated_capture, CaptureRig, ListDecoder, Lookup, MnChain as _, RequestKey,
        Unavailable,
    };

    use super::*;
    use crate::bridge::headers::block_hash_to_base;

    /// A whole-list diff decoded by base-sdk fills the list dashcore builds from the same bytes,
    /// the engine's first list and the one `latest_masternode_list` returns until a newer one.
    fn whole_list_matches(bytes: &[u8], height: u32, network: Network) {
        let core: CoreMnListDiff = deserialize(bytes).expect("dashcore decodes the capture");
        let expected = MasternodeList::from_diff(core, height, network).expect("dashcore's list");

        let mut cursor = bytes;
        let diff = dash_p2p_core::MnListDiff::decode(&mut cursor).expect("base-sdk decodes it");
        assert!(cursor.is_empty());
        // Each commitment takes the ChainLock signature whose index set names it.
        let mut signatures = vec![None; diff.new_quorums().len()];
        for cl_sig in diff.quorum_cl_sigs() {
            let mut bytes = Vec::new();
            cl_sig.sig().encode(&mut bytes);
            let signature = BLSSignature::from(<[u8; 96]>::try_from(bytes).expect("96 bytes"));
            for &index in cl_sig.index_set() {
                signatures[usize::from(index)] =
                    Some(VerifyingChainLockSignaturesType::NonRotating(signature));
            }
        }
        let quorums = diff.new_quorums().iter().zip(signatures).map(|(commitment, signature)| {
            quorum_entry(
                commitment,
                LLMQEntryVerificationStatus::Skipped(
                    LLMQEntryVerificationSkipStatus::NotMarkedForVerification,
                ),
                signature,
            )
            .expect("dashcore reads base-sdk's commitment")
        });
        let mut filled =
            masternode_list(&diff.block_hash(), height, None, None, diff.mn_list(), quorums)
                .expect("dashcore reads base-sdk's entries");
        // dashcore's `from_diff` computes both roots from the list it builds.
        filled.masternode_merkle_root = filled.calculate_masternodes_merkle_root(height);
        filled.llmq_merkle_root = filled.calculate_llmq_merkle_root();
        assert_eq!(filled.masternodes.len(), expected.masternodes.len());
        assert!(filled == expected, "the filled list differs from dashcore's");
    }

    #[test]
    fn whole_list_diffs_fill_dashcores_list_mainnet() {
        whole_list_matches(
            include_bytes!("../../../dash/tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin"),
            2_227_096,
            Network::Mainnet,
        );
    }

    #[test]
    fn whole_list_diffs_fill_dashcores_list_testnet() {
        whole_list_matches(
            include_bytes!("../../../dash/artifacts/mn_list_diff_testnet_0_1296600.bin"),
            1_296_600,
            Network::Testnet,
        );
    }

    /// What [`crosses_at_tip`] checked: published lists, their quorums, verified quorums the
    /// lookup found, and retained lists.
    #[derive(Default)]
    struct Crossed {
        lists: usize,
        quorums: usize,
        found: usize,
        retained: usize,
    }

    /// The list the masternode owner's engine publishes at the rig's tip `tip` crosses the bridge
    /// both ways unchanged: each entry and commitment dashcore→base-sdk
    /// (`masternode_list_entry_to_base`, `quorum_entry_to_base`) and back (`masternode_list`,
    /// `quorum_entry`), and the whole list. Each verified quorum in it is the one dash-mnlist's
    /// lookup finds at its height, filled as `get_quorum_at_height` fills it, and no other quorum
    /// is found. The entries of every list the engine retains cross both ways unchanged too.
    fn crosses_at_tip(rig: &mut CaptureRig, tip: u32, crossed: &mut Crossed) {
        let CaptureRig {
            engine,
            chain,
            config,
        } = &mut *rig;
        engine.tip_changed(chain, config).expect("the rig's chain reads");
        let view = rig.engine.latest_masternode_list().expect("a published list");
        assert_eq!(view.height, tip);
        let list = list_view(&view).expect("the list crosses");

        let entries: Vec<_> = list
            .masternodes
            .values()
            .map(|entry| {
                masternode_list_entry_to_base(&entry.masternode_list_entry)
                    .expect("base-sdk reads dashcore's entry")
            })
            .collect();
        let mut filled_quorums = Vec::new();
        for quorum in list.quorums.values().flat_map(BTreeMap::values) {
            let commitment = quorum_entry_to_base(&quorum.quorum_entry)
                .expect("base-sdk reads dashcore's commitment");
            let (llmq_type, quorum_hash) =
                quorum_id_to_base(quorum.quorum_entry.llmq_type, &quorum.quorum_entry.quorum_hash);
            let (owners, _) = view
                .quorums
                .iter()
                .find(|(c, _)| c.llmq_type() == llmq_type && c.quorum_hash() == quorum_hash)
                .expect("the owner's commitment");
            assert!(commitment == ***owners, "the commitment differs through the bridge");
            let filled = quorum_entry(
                &commitment,
                quorum.verified.clone(),
                quorum.verifying_chain_lock_signature,
            )
            .expect("dashcore reads base-sdk's commitment");
            assert_eq!(&filled, &**quorum);
            // `get_quorum_at_height`'s lookup at this list's height.
            let lookup = rig
                .engine
                .lookup_quorum(llmq_type, &quorum_hash, tip, &rig.chain, &rig.config)
                .expect("the rig's chain reads");
            if quorum.verified == LLMQEntryVerificationStatus::Verified {
                let Lookup::Found(answer) = lookup else {
                    panic!("{tip}: a verified quorum the list holds is found, not {lookup:?}")
                };
                let looked_up =
                    quorum_entry(&answer.commitment, LLMQEntryVerificationStatus::Verified, None)
                        .expect("dashcore reads the found commitment");
                assert_eq!(looked_up, filled);
                crossed.found += 1;
            } else {
                assert!(!matches!(lookup, Lookup::Found(_)), "{tip}: {lookup:?}");
            }
            filled_quorums.push(filled);
            crossed.quorums += 1;
        }
        let filled = masternode_list(
            &block_hash_to_base(&list.block_hash),
            list.known_height,
            list.masternode_merkle_root.map(|root| Hash256::from_lendian(root.to_byte_array())),
            list.llmq_merkle_root.map(|root| Hash256::from_lendian(root.to_byte_array())),
            &entries,
            filled_quorums,
        )
        .expect("dashcore reads base-sdk's entries");
        assert!(filled == list, "the list at {tip} differs through the bridge");
        crossed.lists += 1;

        for height in rig.chain.ancestry().floor()..=tip {
            let id = rig.chain.lookup(&rig.chain.hash(height)).expect("reads").expect("stored");
            let Some(sml) = rig.engine.list(id) else {
                continue;
            };
            for entry in sml.entries() {
                let core = sml_entry(entry).expect("dashcore reads the owner's entry");
                let base = masternode_list_entry_to_base(&core.masternode_list_entry)
                    .expect("base-sdk reads dashcore's entry");
                assert_eq!(masternode_list_entry(&base).expect("and back"), core);
            }
            crossed.retained += 1;
        }
    }

    /// Every list the masternode owner's engine publishes as the testnet rig's tip rises a block
    /// at a time crosses the bridge at that tip ([`crosses_at_tip`]). It covers the lists the
    /// owner retains or publishes.
    #[test]
    fn platform_queries_return_the_same_values_through_the_bridge() {
        const FROM: u32 = 1_574_496;
        let mut rig = CaptureRig::testnet(FROM);
        let to = rig.chain.captured_tip();
        let mut crossed = Crossed::default();
        for tip in FROM..=to {
            if tip > FROM {
                rig.advance(tip);
            }
            crosses_at_tip(&mut rig, tip, &mut crossed);
        }
        let Crossed {
            lists,
            quorums,
            found,
            retained,
        } = crossed;
        assert!(
            lists > 0 && quorums > 0 && found > 0,
            "{lists} lists, {quorums} quorums, {found} found"
        );
        assert!(retained > lists, "{retained} retained lists");
    }

    /// The list the mainnet rig's engine publishes at 2,518,986, from Core's `qrinfo` at that
    /// block and its tip diff, crosses the bridge at that tip ([`crosses_at_tip`]), with at least
    /// one verified quorum found by the lookup. The lists of the `qrinfo`'s cycles it retains are
    /// checked for their entries, each crossing both ways unchanged.
    #[test]
    fn mainnet_platform_queries_return_the_same_values_through_the_bridge() {
        let mut rig = CaptureRig::mainnet();
        let tip = rig.chain.tip();
        assert_eq!(tip, 2_518_986);
        let mut crossed = Crossed::default();
        crosses_at_tip(&mut rig, tip, &mut crossed);
        let Crossed {
            lists,
            quorums,
            found,
            retained,
        } = crossed;
        assert!(
            lists == 1 && quorums == 88 && found > 0,
            "{lists} lists, {quorums} quorums, {found} found"
        );
        assert!(retained > lists, "{retained} retained lists");
    }

    const DML_LISTS: ListDecoder = |bytes| {
        let list = decode_list_s3(&mut &bytes[..]).expect("an evodb list");
        list.iter().map(|d| d.to_sml_entry()).collect()
    };

    /// A list quorum's state maps to dashcore's status: `Verified` stays `Verified`, `Skipped` is
    /// `Skipped(NotMarkedForVerification)`, and every other state, or none, is `Unknown`.
    #[test]
    fn list_quorum_states_map_to_dashcores_statuses() {
        let verified = replay_rotated_capture(
            include_bytes!("../../../test-vectors/lq1-rot/mainnet-1738656.json.gz"),
            DML_LISTS,
        )
        .into_iter()
        .map(|(_, _, state, _)| state)
        .find(|state| matches!(state, QuorumState::Verified(_)))
        .expect("a verified quorum");
        assert_eq!(quorum_status(Some(&verified)), LLMQEntryVerificationStatus::Verified);
        assert_eq!(
            quorum_status(Some(&QuorumState::Skipped)),
            LLMQEntryVerificationStatus::Skipped(
                LLMQEntryVerificationSkipStatus::NotMarkedForVerification
            )
        );
        for state in [
            QuorumState::Unverified,
            QuorumState::Pending(RequestKey::MnListDiff(BlockHash::from([1; 32]))),
            QuorumState::Unavailable(Unavailable::NotServed),
            QuorumState::Unauthenticated,
        ] {
            assert_eq!(
                quorum_status(Some(&state)),
                LLMQEntryVerificationStatus::Unknown,
                "{state:?}"
            );
        }
        assert_eq!(quorum_status(None), LLMQEntryVerificationStatus::Unknown);
    }

    /// The owner's list fills dashcore's list with the roots of the coinbase the engine proved
    /// for it, equal to the roots dashcore computes from the same list, and its quorums with
    /// their mapped statuses and no ChainLock signature. Without a coinbase both roots are `None`.
    #[test]
    fn a_kept_lists_roots_come_from_its_coinbase_and_match_dashcores() {
        let mut rig = CaptureRig::testnet(1_574_496);
        let CaptureRig {
            engine,
            chain,
            config,
        } = &mut rig;
        engine.tip_changed(chain, config).expect("the rig's chain reads");
        let view = rig.engine.latest_masternode_list().expect("a list");
        let cbtx = coinbase_payload(view.coinbase.as_deref().expect("a proved coinbase"))
            .expect("dashcore reads the coinbase");
        assert!(cbtx.version >= 2);

        let filled = list_view(&view).expect("the list crosses");
        assert_eq!((filled.known_height, filled.masternodes.len()), (view.height, view.sml.len()));
        assert_eq!(filled.block_hash, block_hash_from_base(&view.block_hash));
        assert_eq!(filled.masternode_merkle_root, Some(cbtx.merkle_root_masternode_list));
        assert_eq!(filled.llmq_merkle_root, Some(cbtx.merkle_root_quorums));
        assert_eq!(
            filled.masternode_merkle_root,
            filled.calculate_masternodes_merkle_root(view.height)
        );
        assert_eq!(filled.llmq_merkle_root, filled.calculate_llmq_merkle_root());

        assert!(!view.quorums.is_empty());
        let quorums = filled.quorums.values().map(BTreeMap::len).sum::<usize>();
        assert_eq!(quorums, view.quorums.len());
        for (commitment, state) in &view.quorums {
            let quorum = &filled.quorums[&LLMQType::from(commitment.llmq_type().to_base())]
                [&dashcore::QuorumHash::from_byte_array(*commitment.quorum_hash().as_bytes())];
            assert_eq!(quorum.verified, quorum_status(state.as_ref()));
            assert_eq!(quorum.verifying_chain_lock_signature, None);
        }

        let bare = ListView {
            coinbase: None,
            ..view
        };
        let filled = list_view(&bare).expect("the list crosses");
        assert_eq!((filled.masternode_merkle_root, filled.llmq_merkle_root), (None, None));
    }

    /// A list whose coinbase dashcore can't read as a CbTx still crosses whole, with both roots
    /// `None`: the list as without a coinbase.
    #[test]
    fn a_coinbase_dashcore_cannot_read_leaves_the_list_without_roots() {
        let mut rig = CaptureRig::testnet(1_574_496);
        let CaptureRig {
            engine,
            chain,
            config,
        } = &mut rig;
        engine.tip_changed(chain, config).expect("the rig's chain reads");
        let view = rig.engine.latest_masternode_list().expect("a list");
        let mut plain: Transaction =
            from_base("tx", view.coinbase.as_deref().expect("a proved coinbase").raw())
                .expect("dashcore reads the coinbase");
        plain.special_transaction_payload = None;
        let plain = Tx::new(crate::bridge::to_base("tx", &plain).expect("base-sdk reads it"));
        assert!(coinbase_payload(&plain).is_err());

        let unreadable = ListView {
            coinbase: Some(Arc::new(plain)),
            ..view.clone()
        };
        let filled = list_view(&unreadable).expect("the list crosses");
        assert_eq!((filled.masternode_merkle_root, filled.llmq_merkle_root), (None, None));
        assert_eq!((filled.masternodes.len(), filled.known_height), (view.sml.len(), view.height));
        let bare = ListView {
            coinbase: None,
            ..view
        };
        assert_eq!(filled, list_view(&bare).expect("the list crosses"));
    }

    /// A captured `mnlistdiff`'s coinbase crosses as the CbTx payload dashcore decodes from the
    /// same bytes.
    #[test]
    fn a_coinbase_crosses_as_dashcores_cbtx_payload() {
        for bytes in [
            &include_bytes!("../../../dash/tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin")[..],
            &include_bytes!("../../../dash/artifacts/mn_list_diff_testnet_0_1296600.bin")[..],
        ] {
            let core: CoreMnListDiff = deserialize(bytes).expect("dashcore decodes the capture");
            let Some(TransactionPayload::CoinbasePayloadType(expected)) =
                core.coinbase_tx.special_transaction_payload
            else {
                panic!("a CbTx")
            };
            let mut cursor = bytes;
            let diff = dash_p2p_core::MnListDiff::decode(&mut cursor).expect("base-sdk decodes it");
            let tx = Tx::new(diff.cb_tx().clone());
            assert_eq!(coinbase_payload(&tx).expect("dashcore reads it"), expected);
        }
    }
}
