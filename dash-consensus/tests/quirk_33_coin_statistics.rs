//! Quirk 33, the oddities of Core's coin statistics (`kernel/coinstats.cpp:77`,
//! `index/coinstatsindex.cpp:205-210`), by hand. Core's own hashes of whole sets are in
//! `utxo_hash_vectors.rs`, and its per-block amounts in `dash-conformance`'s `coin_stats_goldens`.

use std::sync::Arc;

use dash_consensus::coins::stats::{CoinStatsAccumulator, hash_serialized_2};
use dash_consensus::coins::{BlockUndo, CoinRef, MuHash3072, TxUndo};
use dash_consensus::hash::sha256d;
use dash_consensus::params::genesis_block;
use dash_consensus::primitives::{Header, OutPoint};
use dash_consensus::{Block, Tx, TxRef};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_primitives::{BlockHash, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_types::Numeric as _;

const TRUE: &[u8] = &[0x51];
const RETURN: &[u8] = &[0x6a];

fn out(value: i64, script: &[u8]) -> TxOut {
    TxOut::from_duffs(value, script.to_vec().into())
}

fn tx(version: i16, tx_type: u16, inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> TxRef {
    Arc::new(Tx::new(Transaction::new(version, TxType::new(tx_type), inputs, outputs, 0, vec![])))
}

#[test]
fn quirk_33_hash_serialized_2_varint() {
    // Each transaction's header is 1, not its height and coinbase flag.
    let (a, b) = (out(1, TRUE), out(2, TRUE));
    let at = |n, index| OutPoint::new(TxHash::from_lendian([n; 32]), index);
    let set = [
        (at(1, 0), CoinRef::from_output(&a, 40, false)),
        (at(2, 3), CoinRef::from_output(&b, 1_000, true)),
    ];
    let hash =
        hash_serialized_2(&BlockHash::from_lendian([9; 32]), set.iter().map(|(o, c)| (o, *c)));
    let bytes = [
        &[9; 32][..],
        &[1; 32],
        &[1, 1, 1, 0x51, 1, 0], // header, index + 1, the script with its length, value, end
        &[2; 32],
        &[1, 4, 1, 0x51, 2, 0],
    ];
    assert_eq!(hash, sha256d(&bytes.concat()));

    // An unspendable output is no coin. A block that creates more than it spends and mints, as an
    // asset unlock's does, has a negative unclaimed reward.
    let coinbase = tx(
        1,
        0,
        vec![TxIn::new(OutPoint::new(TxHash::from([0; 32]), u32::MAX), vec![1, 1].into(), 0)],
        vec![out(60, TRUE), out(40, RETURN)],
    );
    let unlock = tx(3, 9, vec![], vec![out(25, TRUE)]);
    let mut set = MuHash3072::new();
    for (tx, value, is_coinbase) in [(&coinbase, 60, true), (&unlock, 25, false)] {
        let coin = out(value, TRUE);
        let coin = CoinRef::from_output(&coin, 1, is_coinbase);
        set.insert_coin(&OutPoint::new(tx.txid(), 0), &coin);
    }
    let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let header = Header::new(genesis_block(&regtest).header());
    let block = Block::new(header, vec![coinbase, unlock]);
    let undo = BlockUndo {
        txs: vec![TxUndo::default()],
    };
    let mut stats = CoinStatsAccumulator::new();
    stats.append_block(1, &block, &undo, 100).expect("the block's own undo");
    let totals = stats.totals();
    assert_eq!((totals.transaction_output_count, totals.total_amount), (2, 85));
    assert_eq!(totals.total_unspendables_scripts, 40);
    assert_eq!(totals.total_unspendables_unclaimed_rewards, -25);
    assert_eq!(stats.finalize(), set.finalize());
}
