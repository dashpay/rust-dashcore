//! US-MINE-01: `getblocktemplate` over a pool with asset unlocks and an MNHF signal, on the whole
//! rdashd node and on dashd `v24::CORE_VERSION`, compared field by field after each pool event.
//!
//! Both nodes take the quorum chain of `ev1_j` (three evonodes, an LLMQ_TEST quorum and four
//! Platform quorums with keys the fixture holds, a funded credit pool), so the signal and the
//! unlocks carry signatures both pools verify. What Core's selection does with each kind
//! (`node/miner.cpp` `addPackageTxs`):
//!
//! - a signal pays no fee; the pool prioritises it by 0.1 DASH on entry (`txmempool.cpp:690-692`),
//!   so it is selected, and stays out once that priority is taken back; of two for one bit only
//!   the one with the lower raw txid is selected;
//! - an unlock of either payload version is selected by its payload's fee. One over the credit
//!   pool's limit, alone or with those already selected, stays out of the block and in the pool;
//!   so does a version 2 unlock whose height window has passed.
//!
//! Then each node mines a block from its own template and the other takes it.
//!
//! Needs dashd `v24::CORE_VERSION` (see `v24`).
// Core: v24.0.7 src/node/miner.cpp:511-818, src/txmempool.cpp:690-692,
// src/evo/creditpool.cpp:200-245, :327-394, src/evo/creditpool.h:143-155,
// src/evo/assetlocktx.cpp:108-152

#[allow(dead_code)]
mod ev1_j;
#[allow(dead_code)]
mod pair;
mod v24;

use std::sync::Arc;

use dash_consensus::Tx;
use dash_consensus::primitives::{Transaction, TxOut, core_serialize};
use dash_params::LlmqType;
use ev1_j::harness::*;
use ev1_j::{FIRST_HEIGHT_QUORUM, MNHF, NEWEST, QuorumChain, TIP, Unlock, sign};
use pair::Pair;
use serde_json::{Value, json};
use v24::{dashd_binary, hex};

/// Past the 5 s a template is kept on an unchanged tip.
const REBUILD: i64 = 6;
/// More than the credit pool holds at any height of the chain.
const OVER_LIMIT: i64 = 1_000_000 * COIN;
/// The fees of the unlocks [`large_unlock`] makes, each above every other unlock's, so that these
/// come first among the unlocks, in this order.
const LARGE_FEES: [u32; 3] = [1_000_000, 900_000, 800_000];
/// The heights an unlock is minable for from its requested height (`assetlocktx.h`).
const UNLOCK_WINDOW: u32 = 48;
/// Regtest's `CreditPoolPeriodBlocks`.
const POOL_PERIOD: u32 = 100;

/// What the pool prioritises a signal by on entry.
const SIGNAL_PRIORITY: i64 = COIN / 10;

/// The nodes' mock clock, and the templates taken as it moves.
struct Templates<'a> {
    pair: &'a Pair,
    now: i64,
}

impl Templates<'_> {
    /// Both nodes' templates built after the pool's last change are equal and select exactly
    /// `expected`; the pools are equal.
    fn selects(&mut self, expected: &[&Tx], what: &str) {
        self.now += REBUILD;
        self.pair.set_time(self.now);
        let template = self.pair.template(self.now, what);
        let [core, ours] = self.pair.pools();
        assert_eq!(ours, core, "the pools {what}");
        let txs = template["transactions"].as_array().unwrap();
        let got = txs.iter().map(|tx| tx["hash"].as_str().unwrap().to_owned()).collect();
        assert_eq!(sorted(got), ids(expected), "{what}");
    }
}

fn id(tx: &Tx) -> String {
    tx.txid().to_string()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

fn ids(txs: &[&Tx]) -> Vec<String> {
    sorted(txs.iter().map(|tx| id(tx)).collect())
}

/// `prioritisetransaction` of `tx` by `delta` on both nodes.
fn prioritise(pair: &Pair, tx: &Tx, delta: i64) {
    for reply in pair.both("prioritisetransaction", json!([id(tx), delta])) {
        assert_eq!((&reply["result"], &reply["error"]), (&json!(true), &Value::Null));
    }
}

/// Two signals for [`EHF_BIT`] that differ by their lock time, the higher raw txid first: Core's
/// order between two of one fee rate is against the order they come in.
fn two_signals(chain: &QuorumChain) -> [Tx; 2] {
    let quorum = &chain.quorums[MNHF];
    let with_sig = |lock_time: u32, sig: &[u8; 96]| {
        let tx = mnhf(EHF_BIT, &quorum.hash, sig);
        let tx = tx.raw();
        Tx::new(Transaction::new(
            tx.version(),
            tx.tx_type(),
            Vec::new(),
            Vec::<TxOut>::new(),
            lock_time,
            tx.extra_payload().clone(),
        ))
    };
    let mut signals = [0, 1].map(|lock_time| {
        let unsigned = with_sig(lock_time, &[0; 96]);
        let hash = ev1_j::signal_sign_hash(EHF_BIT, quorum.hash, &unsigned);
        with_sig(lock_time, &sign::sign(&quorum.key, &hash))
    });
    signals.sort_by(|a, b| b.txid().as_bytes().cmp(a.txid().as_bytes()));
    signals
}

/// A version 1 unlock of `value` and `fee` at `index`, requested at [`TIP`].
fn large_unlock(chain: &QuorumChain, index: u64, value: i64, fee: u32) -> Arc<Tx> {
    let quorum = &chain.quorums[NEWEST];
    let with_sig =
        |sig: &[u8; 96]| unlock_with(1, index, fee, value, 1, TIP, &quorum.hash, sig, &chain.p2pkh);
    let hash = ev1_j::unlock_sign_hash(
        LlmqType::LlmqTestPlatform,
        index,
        quorum.hash,
        &with_sig(&[0; 96]),
    );
    with_sig(&sign::sign(&quorum.key, &hash))
}

/// What the block after [`TIP`] may unlock (`UnlockLimitV24`), from the CbTx balances of dashd's
/// blocks.
fn unlock_limit(pair: &Pair) -> i64 {
    let balance = |height: u32| {
        let hash = pair.dashd.call("getblockhash", json!([height]));
        let cbtx = &pair.dashd.call("getblock", json!([hash, 1]))["cbTx"];
        (cbtx["creditPoolBalance"].as_f64().expect("a balance") * COIN as f64).round() as i64
    };
    let (now, before) = (balance(TIP), balance(TIP - POOL_PERIOD));
    let allowed_drop = (before / 5).max(2000 * COIN);
    (allowed_drop - (before - now)).max(0).min(now)
}

/// dashd, or rdashd, mines a block of its template, and the other answers `submitblock` of it with
/// null; the block's transactions, sorted.
fn mine(pair: &Pair, by_dashd: bool, address: &Value) -> Vec<String> {
    let ask = |dashd: bool, method: &str, params: Value| {
        if dashd {
            pair.dashd.call(method, params)
        } else {
            pair.ours(method, params)
        }
    };
    let hash = ask(by_dashd, "generatetoaddress", json!([1, address]))[0].clone();
    let wire = ask(by_dashd, "getblock", json!([hash, 0]));
    assert_eq!(ask(!by_dashd, "submitblock", json!([wire])), Value::Null, "the other node");
    let [core, ours] = pair.both("getbestblockhash", json!([]));
    assert_eq!((&core["result"], &ours["result"]), (&hash, &hash), "the same tip");
    sorted(block_of(&wire).txs()[1..].iter().map(|tx| id(tx)).collect())
}

#[test]
fn templates_with_asset_unlocks_and_a_signal_are_dashds() {
    let Some(binary) = dashd_binary() else {
        return;
    };
    let scratch = tempfile::tempdir().unwrap();
    let chain = ev1_j::produce(&binary, scratch.path());
    let spend = chain.signed_spend(&binary, scratch.path(), 20_000);

    let pair = Pair::start(&binary, &CHAIN_ARGS);
    pair.set_time(chain.time);
    for (i, block) in chain.setup.iter().enumerate() {
        let [core, ours] = pair.both("submitblock", json!([hex(&core_serialize(&**block))]));
        assert_eq!((&core["result"], &core["error"]), (&Value::Null, &Value::Null), "{}", i + 1);
        assert_eq!((&ours["result"], &ours["error"]), (&Value::Null, &Value::Null), "{}", i + 1);
    }
    let mut templates = Templates {
        pair: &pair,
        now: chain.time,
    };
    templates.selects(&[], "over an empty pool");

    let [signal, again] = two_signals(&chain);
    pair.send(&signal);
    templates.selects(&[&signal], "with a signal");
    prioritise(&pair, &signal, -SIGNAL_PRIORITY);
    templates.selects(&[], "with the signal at no fee");
    prioritise(&pair, &signal, SIGNAL_PRIORITY);
    templates.selects(&[&signal], "with the signal's priority back");

    let unlock_at = |requested: u32, version: u8, index: u64, quorum: usize| {
        let quorum = &chain.quorums[quorum];
        Unlock {
            version,
            index,
            outputs: 1,
            requested,
            quorum: quorum.hash,
        }
        .signed(&quorum.key, &chain.p2pkh)
    };
    let unlock = |version, index, quorum| unlock_at(TIP, version, index, quorum);
    let first = unlock(1, 7, NEWEST);
    pair.send(&first);
    templates.selects(&[&signal, &first], "with a version 1 unlock");
    let second = unlock(2, 8, FIRST_HEIGHT_QUORUM);
    pair.send(&second);
    templates.selects(&[&signal, &first, &second], "with a version 2 unlock");
    pair.send(&spend);
    let selected = [&signal, &*first, &*second, &spend];
    templates.selects(&selected, "with an ordinary spend");

    let too_much = large_unlock(&chain, 9, OVER_LIMIT, LARGE_FEES[0]);
    pair.send(&too_much);
    templates.selects(&selected, "with an unlock over the credit pool's limit");
    let most = unlock_limit(&pair) / 5 * 3;
    let fits = large_unlock(&chain, 12, most, LARGE_FEES[1]);
    let no_longer = large_unlock(&chain, 13, most, LARGE_FEES[2]);
    pair.send(&no_longer);
    let selected = [&signal, &*first, &*second, &spend, &*no_longer];
    templates.selects(&selected, "with an unlock of three fifths of the limit");
    pair.send(&fits);
    let selected = [&signal, &*first, &*second, &spend, &*fits];
    templates.selects(&selected, "with two unlocks over the limit together");

    let expiring = unlock_at(TIP + 1 - UNLOCK_WINDOW, 2, 14, NEWEST);
    pair.send(&expiring);
    let with_expiring = [&selected[..], &[&*expiring]].concat();
    templates.selects(&with_expiring, "with a version 2 unlock in its window's last block");
    prioritise(&pair, &expiring, -SIGNAL_PRIORITY);
    templates.selects(&selected, "with that unlock's fee taken back");

    pair.send(&again);
    let selected = [&again, &*first, &*second, &spend, &*fits];
    templates.selects(&selected, "with a second signal for the bit");

    let address = pair.dashd.call("decodescript", json!(["51"]))["p2sh"].clone();
    assert_eq!(mine(&pair, false, &address), ids(&selected), "rdashd's block");
    prioritise(&pair, &expiring, SIGNAL_PRIORITY);
    templates.selects(&[], "on rdashd's block");
    let [left, _] = pair.pools();
    assert_eq!(left, ids(&[&signal, &too_much, &no_longer, &expiring]), "what the block left");

    let third = unlock(1, 10, NEWEST);
    let fourth = unlock(2, 11, NEWEST);
    pair.send(&third);
    pair.send(&fourth);
    templates.selects(&[&third, &fourth], "with two unlocks on rdashd's block");
    assert_eq!(mine(&pair, true, &address), ids(&[&third, &fourth]), "dashd's block");
    templates.selects(&[], "on dashd's block");
}
