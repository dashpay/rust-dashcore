//! `dashcore::bridge` over the blocks and transactions checked in here. `dash-conformance` runs
//! the same round trips over whole chains.

use std::collections::BTreeSet;
use std::fmt::Debug;

use dash_p2p_core::MnListFormat;
use dash_params::Network as BaseNetwork;
use dash_primitives::{SpecialPayload, TxType};
use dash_script::Recipient;
use dash_types::Hashable;
use dash_types::codec::BaseCodec;
use dashcore::address::Payload;
use dashcore::blockdata::transaction::txin::TxIn;
use dashcore::blockdata::transaction::txout::TxOut;
use dashcore::bls_sig_utils::BLSSignature;
use dashcore::bridge::*;
use dashcore::consensus::{Decodable, Encodable, deserialize, serialize};
use dashcore::hash_types::CycleHash;
use dashcore::network::message_sml::MnListDiff;
use dashcore::transaction::{TransactionPayload, TransactionType};
use dashcore::{
    Address, Block, BlockHash, ChainLock, InstantLock, Network, OutPoint, PlatformNodeId,
    PrivateKey, ProTxHash, PubkeyHash, QuorumHash, ScriptBuf, ScriptHash, Transaction,
    TxMerkleNode, Txid, Witness,
};
use dashcore_crypto::dash_pkc::ecdsa::{
    EcdsaPublicKey as BasePublicKey, EcdsaSecretKey as BaseSecretKey, EcdsaSkBytes,
};
use hex_conservative::decode_to_vec;
use serde_json::Value;

extern crate bsdk_params as dash_params;

const NETWORKS: [Network; 4] =
    [Network::Mainnet, Network::Testnet, Network::Devnet, Network::Regtest];

/// A secret key that reads differently in each byte order.
const SECRET: [u8; 32] = {
    let mut bytes = [0; 32];
    let mut i = 0;
    while i < 32 {
        bytes[i] = i as u8 + 1;
        i += 1;
    }
    bytes
};

/// The hexadecimal strings under `key` in Core's v24 regtest vectors.
fn core_v24(key: &str) -> Vec<Vec<u8>> {
    let vectors: Value =
        serde_json::from_str(include_str!("data/core_v24_regtest.json")).expect("the vectors");
    let list = vectors[key].as_array().expect("a list");
    list.iter().map(|v| decode_to_vec(v["hex"].as_str().expect("hex")).expect("hex")).collect()
}

fn blocks() -> Vec<Vec<u8>> {
    let mut blocks = core_v24("blocks");
    blocks.push(
        include_bytes!(
            "data/testnet_block_000000230d699c59cacfeeb978940f1352f188b2f778f0168df45c5fa4e93dd2.raw"
        )
        .to_vec(),
    );
    for hex in [
        include_str!("data/core_v24_devnet/block_15146.hex"),
        include_str!("data/core_v24_devnet/block_15182.hex"),
        include_str!("data/core_v24_devnet/block_15190.hex"),
    ] {
        blocks.push(decode_to_vec(hex.trim()).expect("hex"));
    }
    blocks
}

fn base_decode<T: BaseCodec>(bytes: &[u8]) -> T {
    let mut rest = bytes;
    let value = T::decode(&mut rest).unwrap_or_else(|e| panic!("base-sdk decodes it: {e}"));
    assert!(rest.is_empty());
    value
}

fn base_encode(value: &impl BaseCodec) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.encode(&mut bytes);
    bytes
}

/// Each side's own decoding of the same bytes is what the other side's crosses to.
fn check_transaction(bytes: &[u8]) -> Transaction {
    let core: Transaction = deserialize(bytes).expect("dashcore decodes it");
    let base: dash_primitives::Transaction = base_decode(bytes);

    let to_base = transaction_to_base(&core).expect("it crosses");
    assert_eq!(to_base, base);
    assert_eq!(base_encode(&to_base), bytes);
    assert_eq!(to_base.hash(), txid_to_base(&core.txid()));

    let from_base = transaction_from_base(&base).expect("it crosses");
    assert_eq!(from_base, core);
    assert_eq!(serialize(&from_base), bytes);

    if let Some(payload) = &core.special_transaction_payload {
        let base = base.decode_payload().expect("a payload").expect("base-sdk decodes it");
        assert!(base.is_complete());
        assert_eq!(payload_to_base(payload).as_ref(), Ok(base.payload()));
        assert_eq!(payload_from_base(base.payload()).as_ref(), Ok(payload));
    }

    assert_eq!(core.input.iter().map(tx_in_to_base).collect::<Vec<_>>(), *base.inputs());
    assert_eq!(base.inputs().iter().map(tx_in_from_base).collect::<Vec<_>>(), core.input);
    assert_eq!(core.output.iter().map(tx_out_to_base).collect::<Vec<_>>(), *base.outputs());
    assert_eq!(base.outputs().iter().map(tx_out_from_base).collect::<Vec<_>>(), core.output);
    core
}

#[test]
fn transactions_of_every_type_round_trip() {
    let types: BTreeSet<u16> = core_v24("transactions")
        .iter()
        .map(|bytes| check_transaction(bytes).tx_type().to_u16())
        .collect();
    let special: Vec<u16> = types.into_iter().filter(|&t| t != 0).collect();
    assert_eq!(special, (1..=12).collect::<Vec<_>>(), "one of each special type");
}

#[test]
fn blocks_round_trip() {
    for bytes in blocks() {
        let core: Block = deserialize(&bytes).expect("dashcore decodes it");
        let base: dash_primitives::Block = base_decode(&bytes);

        assert_eq!(header_to_base(&core.header), base.header());
        assert_eq!(header_from_base(&base.header()), core.header);
        assert_eq!(base.header().hash(), block_hash_to_base(&core.block_hash()));

        let to_base = block_to_base(&core).expect("it crosses");
        assert_eq!(to_base, base);
        assert_eq!(base_encode(&to_base), bytes);
        let from_base = block_from_base(&base).expect("it crosses");
        assert_eq!(from_base, core);
        assert_eq!(serialize(&from_base), bytes);

        for tx in &core.txdata {
            check_transaction(&serialize(tx));
        }
    }
}

/// A payload whose layout this crate doesn't know stays raw, bytes and txid unchanged.
#[test]
fn an_unknown_special_transaction_round_trips() {
    let tx = Transaction {
        version: 3,
        lock_time: 7,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: 1,
            script_pubkey: ScriptBuf::new(),
        }],
        special_transaction_payload: Some(TransactionPayload::RawPayloadType(999, vec![1, 2, 3])),
    };
    assert_eq!(check_transaction(&serialize(&tx)), tx);
    assert_eq!(transaction_to_base(&tx).expect("it crosses").extra_payload(), &[1, 2, 3]);
}

/// base-sdk hashes `Unknown(9)` without the asset unlock txid rule, and this crate reads type 9.
#[test]
fn a_known_type_spelled_as_unknown_is_refused() {
    let transaction = |tx_type| {
        let mut payload = vec![1; 145];
        payload[0] = 2;
        dash_primitives::Transaction::new(3, tx_type, vec![], vec![], 0, payload)
    };
    assert!(transaction_from_base(&transaction(TxType::AssetUnlock)).is_ok());
    assert!(matches!(
        transaction_from_base(&transaction(TxType::Unknown(9))),
        Err(BridgeError::FromBase {
            kind: "transaction",
            ..
        })
    ));
}

#[test]
fn only_what_core_serializes_crosses() {
    let input = TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 3),
        script_sig: ScriptBuf::from_bytes(vec![0x51]),
        sequence: 5,
        witness: Witness::from_slice(&[[1u8, 2]]),
    };
    let without_witness = TxIn {
        witness: Witness::default(),
        ..input.clone()
    };
    assert_eq!(tx_in_from_base(&tx_in_to_base(&input)), without_witness);

    // The payload of a version 2 transaction isn't serialized, but its type is.
    let tx = Transaction {
        version: 2,
        lock_time: 0,
        input: vec![input],
        output: vec![],
        special_transaction_payload: Some(TransactionPayload::RawPayloadType(999, vec![1])),
    };
    let base = transaction_to_base(&tx).expect("it crosses");
    assert_eq!(base.extra_payload(), &[] as &[u8]);
    assert_eq!(base.hash(), txid_to_base(&tx.txid()));
}

/// Core reads an amount as signed; the 8 bytes are the same on both sides.
#[test]
fn amounts_keep_their_bytes() {
    for value in [0, 1, i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
        let output = TxOut {
            value,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a]),
        };
        let base = tx_out_to_base(&output);
        assert_eq!(base.value(), value as i64);
        assert_eq!(base_encode(&base), serialize(&output));
        assert_eq!(tx_out_from_base(&base), output);
    }
}

/// Payloads that one side reads and the other has no value for.
#[test]
fn a_payload_without_a_counterpart_is_an_error() {
    // Core reads the version of a ProRegTx of an unknown version, and nothing after it.
    let unknown_version =
        |rest: &[u8]| TransactionPayload::RawPayloadType(1, [&[0xff, 0xff], rest].concat());
    let base = payload_to_base(&unknown_version(&[])).expect("it crosses");
    assert_eq!(payload_from_base(&base), Ok(unknown_version(&[])));

    let classical = TransactionPayload::ClassicalWithNonStandardVersionTypeBytesPayloadType(5);
    let truncated = TransactionPayload::RawPayloadType(5, vec![1]);
    for payload in [unknown_version(&[7]), classical, truncated] {
        let error = payload_to_base(&payload).expect_err("base-sdk has no such payload");
        assert!(
            matches!(
                error,
                BridgeError::ToBase {
                    kind: "payload",
                    ..
                }
            ),
            "{error}"
        );
    }

    // Payloads only code can build: base-sdk's decoder gives another value, or none.
    let block: Block = deserialize(blocks().last().expect("a block")).expect("it decodes");
    let coinbase = block.txdata[0].special_transaction_payload.as_ref().expect("a CbTx");
    let coinbase = payload_to_base(coinbase).expect("it crosses");
    let SpecialPayload::CoinbaseCommitment(coinbase) = coinbase else {
        panic!("not a CbTx payload");
    };
    let unknown = |tx_type, data| SpecialPayload::Unknown {
        tx_type,
        data,
    };
    let version = |tx_type, version| SpecialPayload::UnknownProTxVersion {
        tx_type,
        version,
    };
    for payload in [
        unknown(TxType::Spend, vec![]),
        unknown(TxType::CoinbaseCommitment, base_encode(&coinbase)),
        unknown(TxType::Unknown(5), base_encode(&coinbase)),
        version(TxType::ProviderRegister, 1),
        version(TxType::AssetLock, 0xffff),
    ] {
        let error = payload_from_base(&payload).expect_err("base-sdk doesn't read it so");
        assert!(
            matches!(
                error,
                BridgeError::FromBase {
                    kind: "payload",
                    ..
                }
            ),
            "{error}"
        );
    }
}

/// Each side's own decoding of a message is what the other side's crosses to.
fn check_message<C, B>(
    bytes: &[u8],
    to_base: impl Fn(&C) -> Result<B, BridgeError>,
    from_base: impl Fn(&B) -> Result<C, BridgeError>,
) where
    C: Decodable + Encodable + PartialEq + Debug,
    B: BaseCodec + PartialEq + Debug,
{
    let core: C = deserialize(bytes).expect("dashcore decodes it");
    let base: B = base_decode(bytes);
    assert!(to_base(&core).as_ref() == Ok(&base), "another base-sdk value");
    assert!(from_base(&base).as_ref() == Ok(&core), "another dashcore value");
    assert_eq!(serialize(&core), bytes);
    assert_eq!(base_encode(&base), bytes);
}

#[test]
fn locks_round_trip() {
    let signature = BLSSignature::from(core::array::from_fn(|i| i as u8));
    let chain_lock = ChainLock {
        block_height: 2_000_000,
        block_hash: BlockHash::from_byte_array([1; 32]),
        signature,
    };
    check_message(&serialize(&chain_lock), chain_lock_to_base, chain_lock_from_base);
    let base = chain_lock_to_base(&chain_lock).expect("it crosses");
    assert_eq!(base.height(), 2_000_000);
    assert_eq!(base.block_hash(), block_hash_to_base(&chain_lock.block_hash));

    let instant_lock = InstantLock {
        version: 1,
        inputs: (0..3).map(|n| OutPoint::new(Txid::from_byte_array([2; 32]), n)).collect(),
        txid: Txid::from_byte_array([3; 32]),
        cyclehash: CycleHash::from_byte_array([4; 32]),
        signature,
    };
    check_message(&serialize(&instant_lock), instant_lock_to_base, instant_lock_from_base);
    let base = instant_lock_to_base(&instant_lock).expect("it crosses");
    assert_eq!(base.txid(), txid_to_base(&instant_lock.txid));
    assert_eq!(base.hash().as_bytes(), &instant_lock.hash().to_byte_array());
    let inputs: Vec<_> = instant_lock.inputs.iter().map(out_point_to_base).collect();
    assert_eq!(*base.inputs(), inputs);
}

/// Mainnet replies of Dash Core. `dash-spv`'s `bridge_round_trips` has more of them.
#[test]
fn masternode_list_messages_round_trip() {
    for bytes in [
        &include_bytes!("data/test_DML_diffs/core_wire/mnlistdiff_2227096_2240504.bin")[..],
        include_bytes!("data/test_DML_diffs/core_wire/mnlistdiff_tip_2518986.bin"),
    ] {
        check_message(bytes, mn_list_diff_to_base, mn_list_diff_from_base);
    }
    let bytes = include_bytes!("data/test_DML_diffs/core_wire/qrinfo_2518986.bin");
    check_message(bytes, qr_info_to_base, qr_info_from_base);
}

#[test]
fn base_sdk_keeps_the_indexes_of_a_chain_lock_signature_as_a_set() {
    let bytes = include_bytes!("data/test_DML_diffs/core_wire/mnlistdiff_2227096_2240504.bin");
    let ascending: MnListDiff = deserialize(bytes).expect("dashcore decodes it");
    let mut diff = ascending.clone();
    let indexes = diff.quorums_chainlock_signatures.iter_mut().map(|s| &mut s.index_set);
    let indexes = indexes.max_by_key(|i| i.len()).expect("a ChainLock signature");
    assert!(indexes.len() > 1);
    indexes.reverse();
    indexes.push(indexes[0]);
    assert_ne!(diff, ascending);
    let base = mn_list_diff_to_base(&diff).expect("it crosses");
    assert_eq!(base, base_decode::<dash_p2p_core::MnListDiff>(&serialize(&diff)));
    assert!(mn_list_diff_from_base(&base) == Ok(ascending), "not the ascending indexes");
}

/// base-sdk reads the layouts before protocol 70230 too; this crate doesn't.
#[test]
fn an_older_layout_is_refused() {
    let bytes = include_bytes!("data/test_DML_diffs/core_wire/mnlistdiff_2227096_2240504.bin");
    let diff: MnListDiff = deserialize(bytes).expect("dashcore decodes it");
    let signatures = serialize(&diff.quorums_chainlock_signatures).len();
    // The layout before ends where the ChainLock signatures start.
    let mut older = &bytes[..bytes.len() - signatures];
    let older = dash_p2p_core::MnListDiff::decode_as(&mut older, MnListFormat::VersionFirst);
    let older = older.expect("base-sdk decodes it");
    let error = mn_list_diff_from_base(&older).expect_err("an older layout");
    assert!(
        matches!(
            error,
            BridgeError::FromBase {
                kind: "mnlistdiff",
                ..
            }
        ),
        "{error}"
    );
}

/// A payload only code can build, which `txid` and `serialize` panic on.
#[test]
fn a_payload_that_does_not_serialize_is_an_error() {
    let mut tx = core_v24("transactions")
        .iter()
        .map(|bytes| deserialize::<Transaction>(bytes).expect("dashcore decodes it"))
        .find(|tx| tx.tx_type() == TransactionType::Coinbase)
        .expect("a CbTx");
    let Some(TransactionPayload::CoinbasePayloadType(cbtx)) = &mut tx.special_transaction_payload
    else {
        panic!("a CbTx payload");
    };
    cbtx.version = 4;
    cbtx.merkle_root_asset_unlocks = None;
    let error = transaction_to_base(&tx).expect_err("it doesn't serialize");
    assert!(
        matches!(
            error,
            BridgeError::ToBase {
                kind: "transaction",
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn scripts_keep_their_bytes() {
    for bytes in [vec![], vec![0x51], (0..=255).collect::<Vec<u8>>()] {
        let script = ScriptBuf::from_bytes(bytes.clone());
        assert_eq!(script_pubkey_to_base(&script).as_bytes(), bytes);
        assert_eq!(script_pubkey_from_base(&script_pubkey_to_base(&script)), script);
        assert_eq!(script_sig_to_base(&script).as_bytes(), bytes);
        assert_eq!(script_sig_from_base(&script_sig_to_base(&script)), script);
    }
}

/// The module documentation's display-direction table.
#[test]
fn hashes_keep_their_bytes_and_print_as_documented() {
    let forward = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let reversed = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
    let short_forward = &forward[..40];
    let short_reversed = &reversed[24..];
    let bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
    let short: [u8; 20] = core::array::from_fn(|i| i as u8);

    macro_rules! check {
        ($core:ident, $to:ident, $from:ident, $bytes:expr, $here:expr, $base:expr) => {
            let core = $core::from_byte_array($bytes);
            let base = $to(&core);
            assert_eq!(base.as_bytes(), &$bytes, stringify!($core));
            assert_eq!($from(&base), core, stringify!($core));
            assert_eq!(core.to_string(), $here, stringify!($core));
            assert_eq!(base.to_string(), $base, concat!("base-sdk's ", stringify!($core)));
        };
    }
    check!(Txid, txid_to_base, txid_from_base, bytes, reversed, reversed);
    check!(BlockHash, block_hash_to_base, block_hash_from_base, bytes, reversed, reversed);
    check!(QuorumHash, quorum_hash_to_base, quorum_hash_from_base, bytes, reversed, reversed);
    check!(TxMerkleNode, merkle_root_to_base, merkle_root_from_base, bytes, reversed, reversed);
    check!(ProTxHash, pro_tx_hash_to_base, pro_tx_hash_from_base, bytes, forward, reversed);
    check!(
        PubkeyHash,
        pubkey_hash_to_base,
        pubkey_hash_from_base,
        short,
        short_forward,
        short_reversed
    );
    check!(
        ScriptHash,
        script_hash_to_base,
        script_hash_from_base,
        short,
        short_forward,
        short_reversed
    );
    check!(
        PlatformNodeId,
        platform_node_id_to_base,
        platform_node_id_from_base,
        short,
        short_forward,
        short_reversed
    );
}

#[test]
fn keys_round_trip_with_their_compression() {
    for compressed in [true, false] {
        for network in NETWORKS {
            let mut key = PrivateKey::from_byte_array(&SECRET, network).expect("a valid key");
            key.compressed = compressed;

            let base: BaseSecretKey = private_key_to_base(&key).expect("it crosses");
            assert_eq!(base.is_compressed(), compressed);
            assert_eq!(private_key_from_base(&base, network).expect("it crosses"), key);
            // Both sides write the same WIF.
            let prefix = network.addr_params().secret_key;
            let base_wif = EcdsaSkBytes::from_bytes(*base.to_bytes(), compressed.into())
                .to_wif(prefix)
                .expect("not zero");
            assert_eq!(*base_wif, key.to_wif());

            let public = key.public_key();
            let base_public = public_key_to_base(&public).expect("it crosses");
            assert_eq!(base_public, base.public_key());
            assert_eq!(base_public.to_bytes(), public.to_bytes());
            assert_eq!(public_key_from_base(&base_public).expect("it crosses"), public);
            assert_eq!(base_public.hash(), pubkey_hash_to_base(&public.pubkey_hash()));
        }
    }
}

/// A hybrid key's hash is of its own form, which this crate can't write.
#[test]
fn a_hybrid_public_key_is_refused() {
    let key = PrivateKey::from_byte_array(&SECRET, Network::Mainnet).expect("a valid key");
    let hybrid = public_key_to_base(&key.public_key()).expect("it crosses").to_hybrid();
    let hybrid = BasePublicKey::from_bytes(&hybrid).expect("base-sdk takes hybrid keys");
    assert!(matches!(
        public_key_from_base(&hybrid),
        Err(BridgeError::FromBase {
            kind: "public key",
            ..
        })
    ));
}

#[test]
fn addresses_round_trip_on_every_network() {
    for network in NETWORKS {
        for payload in [
            Payload::PubkeyHash(PubkeyHash::from_byte_array([1; 20])),
            Payload::ScriptHash(ScriptHash::from_byte_array([2; 20])),
        ] {
            let address = Address::new(network, payload);
            let base = address_to_base(&address);
            assert_eq!(address_from_base(&base, network).expect("it crosses"), address);
            // The same string and the same script on both sides.
            let params = network.addr_params();
            assert_eq!(base.to_base58c(params), Some(address.to_string()));
            assert_eq!(Recipient::from_base58c(&address.to_string(), params), Some(base.clone()));
            let mut script = Vec::new();
            base.to_script(&mut script);
            assert_eq!(script, address.script_pubkey().to_bytes());
        }
    }
}

#[test]
fn a_recipient_without_an_address_is_refused() {
    let key = PrivateKey::from_byte_array(&SECRET, Network::Mainnet).expect("a valid key");
    for script in
        [ScriptBuf::new_p2pk(&key.public_key()), ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x02])]
    {
        let recipient = Recipient::from_script(script.as_bytes()).expect("base-sdk knows it");
        assert!(matches!(
            address_from_base(&recipient, Network::Mainnet),
            Err(BridgeError::FromBase {
                kind: "address",
                ..
            })
        ));
        assert!(Address::from_script(&script, Network::Mainnet).is_err());
    }
}

#[test]
fn networks_round_trip() {
    for base in [BaseNetwork::Main, BaseNetwork::Testnet3, BaseNetwork::Regtest] {
        let network = network_from_base(base);
        assert_eq!(network_to_base(network), Some(base));
        assert_eq!(network.magic(), u32::from_le_bytes(base.chain().message_start));
    }
    assert_eq!(network_to_base(Network::Devnet), None);
}
