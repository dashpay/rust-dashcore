//! The `dashcore::bridge` leg (BS14): what one library decoded crosses to what the other library
//! decoded from the same bytes, both ways.
//!
//! Per block both libraries decoded:
//! - the block, so its header and every transaction, crosses each way; a block that doesn't is
//!   taken apart to name the header or the transactions;
//! - each input and output, which the transactions' bytes don't go through, crosses each way;
//! - a special transaction's payload, decoded by each library, crosses each way, and one that
//!   base-sdk doesn't read to its end is refused;
//! - an output script pays the same address on both sides, with the same string, and the address
//!   crosses each way;
//! - the public key of a P2PKH input crosses each way with its bytes and its hash.
//!
//! Every `bridge.*` record is against the bridge. The other legs' records for the same block show
//! whether a library, and not the bridge, is the one that is wrong.

use dash_primitives::SpecialPayload;
use dash_script::Recipient;
use dash_types::Hashable;
use dashcore::block::Block as DcBlock;
use dashcore::bridge::{
    address_from_base, address_to_base, block_from_base, block_to_base, header_from_base,
    header_to_base, payload_from_base, payload_to_base, pubkey_hash_to_base, public_key_from_base,
    public_key_to_base, transaction_from_base, transaction_to_base, tx_in_from_base, tx_in_to_base,
    tx_out_from_base, tx_out_to_base,
};
use dashcore::script::Instruction;
use dashcore::transaction::TransactionPayload;
use dashcore::{Address, Network, PublicKey, Script, ScriptBuf};

use crate::check::{Sink, TxRef};
use crate::report::{Side, Stats};

const SIDE: Side = Side::Bridge;

/// Runs the leg on one block, given each library's decoding of it.
pub(crate) fn check(
    sink: &mut Sink<'_>,
    dc: &DcBlock,
    bs: &dash_primitives::Block,
    txs: &[TxRef<'_>],
    stats: &mut Stats,
) {
    stats.bridge_blocks += 1;
    let to_base = block_to_base(dc);
    let from_base = block_from_base(bs);
    if to_base.as_ref() != Ok(bs) || from_base.as_ref() != Ok(dc) {
        check_parts(sink, dc, bs, txs);
    }

    // The bridge maps the networks' names; a devnet's addresses are testnet's.
    let network: Network = sink.net().parse().unwrap_or(Network::Regtest);
    for (i, (dc_tx, bs_tx)) in dc.txdata.iter().zip(bs.transactions()).enumerate() {
        let txref = txs.get(i).copied();
        if !(dc_tx.input.iter().map(tx_in_to_base).eq(bs_tx.inputs().iter().cloned())
            && bs_tx.inputs().iter().map(tx_in_from_base).eq(dc_tx.input.iter().cloned()))
        {
            sink.fail("bridge.inputs", SIDE, txref, "an input does not cross");
        }
        if !(dc_tx.output.iter().map(tx_out_to_base).eq(bs_tx.outputs().iter().cloned())
            && bs_tx.outputs().iter().map(tx_out_from_base).eq(dc_tx.output.iter().cloned()))
        {
            sink.fail("bridge.outputs", SIDE, txref, "an output does not cross");
        }
        if let (Some(dc_payload), Some(decoded)) =
            (&dc_tx.special_transaction_payload, bs_tx.decode_payload())
        {
            stats.bridge_payloads += 1;
            let bs_payload = decoded.ok().filter(|d| d.is_complete()).map(|d| d.into_payload());
            if let Err(e) = check_payload(dc_payload, bs_payload.as_ref()) {
                sink.fail("bridge.payload", SIDE, txref, e);
            }
        }
        for (n, (dc_out, bs_out)) in dc_tx.output.iter().zip(bs_tx.outputs()).enumerate() {
            let script = &dc_out.script_pubkey;
            if let Err(e) = check_address(script, bs_out.script_pubkey().as_bytes(), network, stats)
            {
                sink.push(
                    "bridge.address",
                    SIDE,
                    txref,
                    Some(format!("outputs[{n}]")),
                    None,
                    None,
                    e,
                );
            }
        }
        for (n, input) in dc_tx.input.iter().enumerate() {
            if let Some(key) = p2pkh_key(&input.script_sig) {
                stats.bridge_keys += 1;
                if let Err(e) = check_key(&key) {
                    sink.push(
                        "bridge.key",
                        SIDE,
                        txref,
                        Some(format!("inputs[{n}]")),
                        None,
                        None,
                        e,
                    );
                }
            }
        }
    }
}

/// Names what doesn't cross in a block that doesn't.
fn check_parts(sink: &mut Sink<'_>, dc: &DcBlock, bs: &dash_primitives::Block, txs: &[TxRef<'_>]) {
    sink.fail("bridge.block", SIDE, None, "the block does not cross");
    if header_to_base(&dc.header) != bs.header() {
        sink.fail("bridge.header_to_base", SIDE, None, "");
    }
    if header_from_base(&bs.header()) != dc.header {
        sink.fail("bridge.header_from_base", SIDE, None, "");
    }
    for (i, (dc_tx, bs_tx)) in dc.txdata.iter().zip(bs.transactions()).enumerate() {
        let txref = txs.get(i).copied();
        match transaction_to_base(dc_tx) {
            Ok(tx) if tx == *bs_tx => {}
            Ok(_) => sink.fail("bridge.tx_to_base", SIDE, txref, "another transaction"),
            Err(e) => sink.fail("bridge.tx_to_base", SIDE, txref, e.to_string()),
        }
        match transaction_from_base(bs_tx) {
            Ok(tx) if tx == *dc_tx => {}
            Ok(_) => sink.fail("bridge.tx_from_base", SIDE, txref, "another transaction"),
            Err(e) => sink.fail("bridge.tx_from_base", SIDE, txref, e.to_string()),
        }
    }
}

/// `bs` is None if base-sdk doesn't read the payload to its end.
fn check_payload(dc: &TransactionPayload, bs: Option<&SpecialPayload>) -> Result<(), String> {
    let to_base = payload_to_base(dc);
    let Some(bs) = bs else {
        return match to_base {
            Err(_) => Ok(()),
            Ok(payload) => Err(format!("crosses to {payload:?}, which base-sdk refuses")),
        };
    };
    match to_base {
        Ok(payload) if payload == *bs => {}
        other => return Err(format!("crosses to {other:?}, not {bs:?}")),
    }
    match payload_from_base(bs) {
        Ok(payload) if payload == *dc => Ok(()),
        other => Err(format!("crosses from base-sdk to {other:?}, not {dc:?}")),
    }
}

/// Each library's address of an output script, if it has one, is the other's.
fn check_address(
    dc_script: &ScriptBuf,
    bs_script: &[u8],
    network: Network,
    stats: &mut Stats,
) -> Result<(), String> {
    let address = Address::from_script(dc_script, network).ok();
    let recipient = Recipient::from_script(bs_script);
    let crossed = recipient.as_ref().and_then(|r| address_from_base(r, network).ok());
    if crossed != address {
        return Err(format!("{recipient:?} crosses to {crossed:?}, not {address:?}"));
    }
    let Some(address) = address else {
        return Ok(());
    };
    stats.bridge_addresses += 1;
    let to_base = address_to_base(&address);
    if Some(&to_base) != recipient.as_ref() {
        return Err(format!("{address} crosses to {to_base:?}, not {recipient:?}"));
    }
    let string = to_base.to_base58c(network.addr_params());
    if string.as_ref() != Some(&address.to_string()) {
        return Err(format!("{address} prints as {string:?} in base-sdk"));
    }
    Ok(())
}

/// The key of a scriptSig that is a signature push and a public key push, if `dashcore` has it.
fn p2pkh_key(script_sig: &Script) -> Option<PublicKey> {
    let mut pushes = script_sig.instructions();
    let (Some(Ok(Instruction::PushBytes(_))), Some(Ok(Instruction::PushBytes(key))), None) =
        (pushes.next(), pushes.next(), pushes.next())
    else {
        return None;
    };
    PublicKey::from_slice(key.as_bytes()).ok()
}

fn check_key(key: &PublicKey) -> Result<(), String> {
    let base = public_key_to_base(key).map_err(|e| e.to_string())?;
    if base.to_bytes() != key.to_bytes() {
        return Err(format!("{key} crosses to other bytes"));
    }
    if base.hash() != pubkey_hash_to_base(&key.pubkey_hash()) {
        return Err(format!("{key} has another hash in base-sdk"));
    }
    match public_key_from_base(&base) {
        Ok(back) if back == *key => Ok(()),
        other => Err(format!("{key} comes back as {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use dashcore::consensus::{Encodable as _, deserialize};
    use serde_json::Value;

    use super::*;
    use crate::check::Context;

    fn run(dc: &[u8], bs: &[u8]) -> (Vec<String>, Stats) {
        use dash_types::codec::BaseCodec;
        let dc: DcBlock = deserialize(dc).unwrap();
        let bs = dash_primitives::Block::decode(&mut &bs[..]).unwrap();
        let ctx = Context {
            net: "testnet".into(),
            source: "test",
        };
        let mut sink = Sink::new(&ctx, None, None);
        let mut stats = Stats::default();
        check(&mut sink, &dc, &bs, &[], &mut stats);
        (sink.out.into_iter().map(|m| m.check).collect(), stats)
    }

    /// Testnet block 7090, whose last transaction is a P2PKH spend.
    fn block() -> Vec<u8> {
        let v: Value =
            serde_json::from_str(include_str!("../tests/data/testnet-7090.json")).unwrap();
        hex_conservative::decode_to_vec(v["hex"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn a_block_both_libraries_decoded_crosses() {
        let block = block();
        let (found, stats) = run(&block, &block);
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(stats.bridge_blocks, 1);
        assert!(stats.bridge_addresses > 0 && stats.bridge_keys > 0, "{stats:?}");
    }

    /// A value that differs on the other side is named: the header, then the last transaction's
    /// lock time.
    #[test]
    fn a_difference_is_named() {
        let block = block();
        let mut other = block.clone();
        other[76] ^= 1;
        let (found, _) = run(&block, &other);
        assert_eq!(found, ["bridge.block", "bridge.header_to_base", "bridge.header_from_base"]);

        let mut other = block.clone();
        *other.last_mut().unwrap() ^= 1;
        let (found, _) = run(&block, &other);
        assert_eq!(found, ["bridge.block", "bridge.tx_to_base", "bridge.tx_from_base"]);
    }

    #[test]
    fn an_input_and_an_output_that_differ_are_named() {
        let block = block();
        let mut dc: DcBlock = deserialize(&block).unwrap();
        let tx = dc.txdata.last_mut().unwrap();
        tx.input[0].sequence ^= 1;
        tx.output[0].value ^= 1;
        let (found, _) = run(&dashcore::consensus::serialize(&dc), &block);
        let parts = ["bridge.block", "bridge.tx_to_base", "bridge.tx_from_base"];
        assert_eq!(found, [&parts[..], &["bridge.inputs", "bridge.outputs"]].concat());
    }

    #[test]
    fn a_payload_that_differs_is_named() {
        let block = block();
        let dc: DcBlock = deserialize(&block).unwrap();
        let bs = block_to_base(&dc).unwrap();
        let dc = dc.txdata[0].special_transaction_payload.as_ref();
        let bs = bs.transactions()[0].decode_payload().map(|p| p.unwrap().into_payload());
        let (Some(dc), Some(bs)) = (dc, bs) else {
            panic!("the coinbase has no payload");
        };
        assert_eq!(check_payload(dc, Some(&bs)), Ok(()));
        assert!(check_payload(dc, None).is_err());
        let truncated = TransactionPayload::RawPayloadType(5, vec![1]);
        assert_eq!(check_payload(&truncated, None), Ok(()));
        // It crosses to `bs`, and `bs` crosses back to the decoded payload.
        let mut bytes = Vec::new();
        dc.consensus_encode(&mut bytes).unwrap();
        let raw = TransactionPayload::RawPayloadType(5, bytes);
        assert!(check_payload(&raw, Some(&bs)).unwrap_err().contains("from base-sdk"));
        let other = SpecialPayload::Unknown {
            tx_type: dash_primitives::TxType::CoinbaseCommitment,
            data: vec![1],
        };
        assert!(check_payload(dc, Some(&other)).is_err());
    }

    #[test]
    fn an_address_that_differs_is_named() {
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend([7; 20]);
        p2pkh.extend([0x88, 0xac]);
        let script = ScriptBuf::from_bytes(p2pkh.clone());
        let mut stats = Stats::default();
        assert_eq!(check_address(&script, &p2pkh, Network::Mainnet, &mut stats), Ok(()));
        assert_eq!(stats.bridge_addresses, 1);
        p2pkh[5] ^= 1;
        assert!(check_address(&script, &p2pkh, Network::Mainnet, &mut stats).is_err());
    }
}
