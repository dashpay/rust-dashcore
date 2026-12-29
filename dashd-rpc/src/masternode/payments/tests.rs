use std::collections::BTreeMap;
use std::sync::Mutex;

use dash_consensus::{Header, Tx};
use dash_primitives::{BlockHeader, OutPoint, Transaction, TxHash, TxIn, TxType};

use super::*;
use crate::core_write::dmn::tests::{evo_dmn, p2pkh, params};
use crate::indexes::{BlockFilterRead, FilterHeaders, IndexSummary, RetrievedTx};
use crate::protocol::{RPC_INVALID_ADDRESS_OR_KEY, RPC_TYPE_ERROR};
use crate::request::JsonRpcRequest;
use crate::testutil::FakeControl;

/// `evo_dmn(n, 4)` paid to `p2pkh(0x70 + n)`, its operator reward set but no operator payout.
fn mn(n: u8) -> Arc<Dmn> {
    let mut dmn = evo_dmn(n, 4);
    let mut cold = (*dmn.cold).clone();
    cold.script_payout = p2pkh(0x70 + n);
    dmn.cold = Arc::new(cold);
    Arc::new(dmn)
}

/// A chain of `blocks` (genesis first) whose active tip is the last, and a header-only block.
/// Each block's payee is the masternode `payees` holds at its height.
#[derive(Default)]
struct FakeChain {
    blocks: Vec<Arc<Block>>,
    header_only: Option<BlockHash>,
    unreadable: Option<BlockHash>,
    payees: BTreeMap<i32, Arc<Dmn>>,
    projection: Vec<Arc<Dmn>>,
    /// Each entry read: its height, fees and direction.
    entries: Mutex<Vec<(i32, i64, bool)>>,
}

impl FakeChain {
    fn height_of(&self, hash: &BlockHash) -> Option<usize> {
        self.blocks.iter().position(|b| b.hash() == *hash)
    }

    fn list() -> Arc<MnList> {
        Arc::new(MnList::new(BlockHash::from([7; 32]), 0, 0))
    }
}

impl NodeMnPayments for FakeChain {
    fn winners(&self, count: Result<i32, RpcError>) -> Result<Option<WinnersRead>, EvoError> {
        let Some(tip) = self.blocks.len().checked_sub(1) else {
            return Ok(None);
        };
        let count = count.map_err(EvoError::Param)?;
        let tip_height = tip as i32;
        let payees = ((tip_height - count).max(1)..=tip_height)
            .map(|h| (h, self.payees.get(&h).cloned()))
            .collect();
        Ok(Some(WinnersRead {
            tip_height,
            tip_list: FakeChain::list(),
            payees,
            projection: self.projection.clone(),
        }))
    }

    fn payments_start(&self, hash: Option<BlockHash>) -> Result<Option<BlockHash>, EvoError> {
        let height = match hash {
            None => match self.blocks.len().checked_sub(1) {
                Some(tip) => tip,
                None => return Ok(None),
            },
            Some(hash) if Some(hash) == self.header_only => return Err(EvoError::NotInMainChain),
            Some(hash) => self.height_of(&hash).ok_or(EvoError::Block {
                name: "blockhash",
                value_str: hash.to_string(),
                failure: crate::evo::BlockFailure::NotFound(hash),
            })?,
        };
        Ok((height > 0).then(|| self.blocks[height].hash()))
    }

    fn payments_block(&self, hash: &BlockHash) -> Option<Arc<Block>> {
        if Some(*hash) == self.unreadable {
            return None;
        }
        self.height_of(hash).map(|h| Arc::clone(&self.blocks[h]))
    }

    fn payments_entry(
        &self,
        block: Arc<Block>,
        fees: i64,
        forward: bool,
    ) -> Result<PaymentsEntry, EvoError> {
        let h = self.height_of(&block.hash()).unwrap();
        self.entries.lock().unwrap().push((h as i32, fees, forward));
        let payee = self.payees.get(&(h as i32));
        let next = if forward {
            h + 1
        } else {
            h - 1
        };
        let next = self.blocks.get(next).filter(|_| next > 0).map(|b| b.hash());
        Ok(PaymentsEntry {
            height: h as i32,
            block_hash: block.hash(),
            payees: vec![
                TxOut::from_duffs(100, vec![0x6a].into()),
                TxOut::from_duffs(1_000 + fees, p2pkh(h as u8).into()),
            ],
            pro_tx_hash: payee.map(|dmn| dmn.pro_tx_hash),
            tip_list: FakeChain::list(),
            next,
        })
    }
}

/// Superblocks triggered at the heights `at` holds, and every check made.
#[derive(Default)]
struct FakeSuperblocks {
    at: BTreeMap<i32, Superblock>,
    checks: Mutex<Vec<i32>>,
}

impl NodeSuperblocks for FakeSuperblocks {
    fn superblock(&self, _: &Arc<MnList>, height: i32) -> Superblock {
        self.checks.lock().unwrap().push(height);
        self.at.get(&height).cloned().unwrap_or(Superblock::NotTriggered)
    }
}

/// The mempool, then the txindex when one runs.
#[derive(Default)]
struct FakeLookup {
    mempool: Vec<Transaction>,
    txindex: Option<Vec<Transaction>>,
    waits: Mutex<usize>,
}

impl TxLookup for FakeLookup {
    fn txindex_ready(&self) -> Option<bool> {
        *self.waits.lock().unwrap() += 1;
        self.txindex.as_ref().map(|_| true)
    }

    fn get_transaction(&self, block: Option<&BlockHash>, txid: &TxHash) -> Option<RetrievedTx> {
        assert!(block.is_none());
        let index = self.txindex.iter().flatten();
        let tx = self.mempool.iter().chain(index).find(|tx| Tx::new((*tx).clone()).txid() == *txid);
        tx.map(|tx| (Arc::new(tx.clone()), None))
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        unreachable!()
    }

    fn block_filter(&self, _: Option<&str>, _: Option<&BlockHash>) -> BlockFilterRead {
        unreachable!()
    }

    fn filter_headers(&self, _: &str, _: &[BlockHash]) -> Result<FilterHeaders, BlockFilterRead> {
        unreachable!()
    }
}

fn spend(prevouts: &[OutPoint], outputs: &[i64]) -> Transaction {
    Transaction::new(
        2,
        TxType::Spend,
        prevouts.iter().map(|&p| TxIn::new(p, vec![0x51].into(), u32::MAX)).collect(),
        outputs.iter().map(|&v| TxOut::from_duffs(v, vec![0x51].into())).collect(),
        0,
        Vec::new(),
    )
}

fn txid(tx: &Transaction) -> TxHash {
    Tx::new(tx.clone()).txid()
}

/// A block of a coinbase tagged `n` and `txs`.
fn block(n: u8, txs: &[Transaction]) -> Arc<Block> {
    let coinbase = spend(&[OutPoint::new(TxHash::from([0; 32]), u32::MAX)], &[i64::from(n)]);
    let header =
        BlockHeader::new(0x2000_0000, BlockHash::from([n; 32]), Default::default(), 1, 0, 0);
    let txs = std::iter::once(coinbase).chain(txs.iter().cloned());
    Arc::new(Block::new(Header::new(header), txs.map(|tx| Arc::new(Tx::new(tx))).collect()))
}

/// Ten blocks; block 4 spends two outputs of the funding transaction for a fee of 70.
fn funded() -> (FakeChain, FakeLookup) {
    let funding = spend(&[OutPoint::new(TxHash::from([9; 32]), 0)], &[500, 300]);
    let fee = spend(&[OutPoint::new(txid(&funding), 0), OutPoint::new(txid(&funding), 1)], &[730]);
    let blocks = (0..10).map(|n| {
        block(
            n,
            if n == 4 {
                std::slice::from_ref(&fee)
            } else {
                &[]
            },
        )
    });
    let payees = (1..10).map(|h| (h, mn(h as u8))).collect();
    let chain = FakeChain {
        blocks: blocks.collect(),
        header_only: Some(BlockHash::from([0xee; 32])),
        payees,
        projection: (20..22).map(mn).collect(),
        ..Default::default()
    };
    let lookup = FakeLookup {
        txindex: Some(vec![funding]),
        ..Default::default()
    };
    (chain, lookup)
}

struct Rig {
    server: Arc<RpcServer>,
    chain: Arc<FakeChain>,
    superblocks: Arc<FakeSuperblocks>,
    lookup: Arc<FakeLookup>,
}

fn rig_of(chain: FakeChain, superblocks: FakeSuperblocks, lookup: FakeLookup) -> Rig {
    let (chain, superblocks, lookup) = (Arc::new(chain), Arc::new(superblocks), Arc::new(lookup));
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    crate::commands::register_control_commands(&server);
    let (c, s, l) = (Arc::clone(&chain), Arc::clone(&superblocks), Arc::clone(&lookup));
    register_masternode_payments_commands(&server, c, s, l, params(false));
    server.start();
    server.set_warmup_finished();
    Rig {
        server,
        chain,
        superblocks,
        lookup,
    }
}

fn rig() -> Rig {
    let (chain, lookup) = funded();
    rig_of(chain, FakeSuperblocks::default(), lookup)
}

fn call(rig: &Rig, method: &str, params: &str) -> Result<UniValue, RpcError> {
    rig.server.execute(&JsonRpcRequest {
        method: method.into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn ok(rig: &Rig, method: &str, params: &str) -> String {
    call(rig, method, params).unwrap().write()
}

fn err(rig: &Rig, method: &str, params: &str) -> (i32, String) {
    match call(rig, method, params).unwrap_err() {
        RpcError::Json {
            code,
            message,
        } => (code, message),
        RpcError::Type(message) => (RPC_TYPE_ERROR, message),
        RpcError::Runtime(message) => (RPC_MISC_ERROR, message),
    }
}

fn keys(v: &UniValue) -> Vec<String> {
    match v {
        UniValue::Obj(fields) => fields.iter().map(|(k, _)| k.clone()).collect(),
        other => panic!("{}", other.write()),
    }
}

/// `evo_dmn(n, _)`'s owner payout, then its operator payout when one is set.
fn payee_text(n: u8, operator: Option<u8>) -> String {
    let p = params(false);
    let owner = script_address_text(&p2pkh(0x70 + n), &p).unwrap();
    match operator {
        Some(op) => format!("{owner}, {}", script_address_text(&p2pkh(op), &p).unwrap()),
        None => owner,
    }
}

const TIP: i32 = 9;

// Core: rpc/masternode.cpp v24.0.3:303-354
#[test]
fn winners_lists_count_heights_to_the_tip_then_twenty_projected() {
    let rig = rig();
    let heights = |params: &str| keys(&call(&rig, "masternode winners", params).unwrap());
    let range = |from: i32| (from..=TIP + 2).map(|h| h.to_string()).collect::<Vec<_>>();
    assert_eq!(heights("[]"), range(1));
    assert_eq!(heights("[0]"), range(TIP));
    assert_eq!(heights("[3]"), range(TIP - 3));
    assert_eq!(heights("[10]"), range(1));
    assert_eq!(heights("[2147483647]"), range(1));
    assert_eq!(heights("[null]"), heights("[10]"));
    let one = call(&rig, "masternode winners", "[0]").unwrap();
    assert_eq!(
        one.write(),
        format!(
            r#"{{"9":"{}","10":"{}","11":"{}"}}"#,
            payee_text(9, None),
            payee_text(20, None),
            payee_text(21, None)
        )
    );
}

/// A past height without a payee is left out; a projected one is always listed.
#[test]
fn winners_skips_heights_without_a_payee() {
    let (mut chain, lookup) = funded();
    chain.payees.remove(&8);
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    let listed = keys(&call(&rig, "masternode winners", "[2]").unwrap());
    assert_eq!(listed, ["7", "9", "10", "11"]);
    assert_eq!(*rig.superblocks.checks.lock().unwrap(), [7, 9, 10, 11]);
}

/// The operator's payout follows the owner's when its reward is set and its script is not empty.
// Core: rpc/masternode.cpp v24.0.3:229-251
#[test]
fn winners_appends_the_operator_payout_when_rewarded() {
    let (mut chain, lookup) = funded();
    let with_operator = |reward: u16, script: Vec<u8>| {
        let mut dmn = (*mn(9)).clone();
        let mut cold = (*dmn.cold).clone();
        cold.script_operator_payout = script;
        dmn.cold = Arc::new(cold);
        dmn.operator_reward = reward;
        Arc::new(dmn)
    };
    chain.payees.insert(9, with_operator(1234, p2pkh(0x33)));
    chain.projection = vec![with_operator(0, p2pkh(0x34)), with_operator(1234, Vec::new()), mn(5)];
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    let out = call(&rig, "masternode winners", "[0]").unwrap();
    let text = |h: &str| field(&out, h);
    assert_eq!(text("9"), payee_text(9, Some(0x33)));
    assert_eq!(text("10"), payee_text(9, None));
    assert_eq!(text("11"), payee_text(9, None));
}

fn field(v: &UniValue, key: &str) -> String {
    let UniValue::Obj(fields) = v else {
        panic!("{}", v.write())
    };
    fields.iter().find(|(k, _)| k == key).unwrap().1.get_str().unwrap().to_owned()
}

/// The filter keeps the heights whose payee text contains it, superblock payees included.
#[test]
fn winners_filter_matches_the_payments_text() {
    let rig = rig();
    let wanted = payee_text(7, None);
    let filter = format!(r#"[10,"{}"]"#, &wanted[3..12]);
    assert_eq!(keys(&call(&rig, "masternode winners", &filter).unwrap()), ["7"]);
    assert_eq!(ok(&rig, "masternode winners", r#"[10,"zz-no"]"#), "{}");
    assert_eq!(keys(&call(&rig, "masternode winners", r#"[0,""]"#).unwrap()), ["9", "10", "11"]);
}

/// A triggered superblock appends its payees (an empty list prints "Unknown"); one whose
/// payments are not found appends "error".
// Core: rpc/masternode.cpp v24.0.3:252-269
#[test]
fn winners_appends_superblock_payees_or_error() {
    let (chain, lookup) = funded();
    let p = params(false);
    let at = BTreeMap::from([
        (
            9,
            Superblock::Payments(vec![
                TxOut::from_duffs(5, p2pkh(0x61).into()),
                TxOut::from_duffs(6, vec![0x6a].into()),
                TxOut::from_duffs(7, p2pkh(0x62).into()),
            ]),
        ),
        (10, Superblock::Failed),
        (11, Superblock::Payments(Vec::new())),
    ]);
    let superblocks = FakeSuperblocks {
        at,
        ..Default::default()
    };
    let rig = rig_of(chain, superblocks, lookup);
    let out = call(&rig, "masternode winners", "[0]").unwrap();
    let a = |b| script_address_text(&p2pkh(b), &p).unwrap();
    assert_eq!(field(&out, "9"), format!("{}, {}, , {}", payee_text(9, None), a(0x61), a(0x62)));
    assert_eq!(field(&out, "10"), format!("{}, error", payee_text(20, None)));
    assert_eq!(field(&out, "11"), format!("{}, Unknown", payee_text(21, None)));
    let filtered = call(&rig, "masternode winners", r#"[0,"error"]"#).unwrap();
    assert_eq!(keys(&filtered), ["10"]);
}

// Core: rpc/masternode.cpp v24.0.3:309-326
#[test]
fn winners_checks_its_arguments_after_the_tip() {
    let rig = rig();
    let w = |params| err(&rig, "masternode winners", params);
    assert_eq!(w("[-1]"), (RPC_INVALID_PARAMETER, "Negative count".into()));
    assert_eq!(w("[-2147483648]"), (RPC_INVALID_PARAMETER, "Negative count".into()));
    assert_eq!(w("[2147483648]").1, "JSON integer out of range");
    assert_eq!(w("[1.5]").1, "JSON integer out of range");
    let empty = rig_of(FakeChain::default(), FakeSuperblocks::default(), FakeLookup::default());
    for params in ["[]", "[-1]", "[2147483648]"] {
        assert_eq!(ok(&empty, "masternode winners", params), "null", "{params}");
    }
    let type_error = |position: &str, ty: &str| {
        format!(
            "Wrong type passed:\n{{\n    \"Position {position}\": \"JSON value of type {ty}\"\n}}"
        )
    };
    let string = type_error("1 (count)", "string is not of expected type number");
    assert_eq!(err(&empty, "masternode winners", r#"["1"]"#).1, string);
    let number = type_error("2 (filter)", "number is not of expected type string");
    assert_eq!(err(&empty, "masternode winners", "[1,2]").1, number);
}

/// The fees of each entry, and its object in Core's key order.
// Core: rpc/masternode.cpp v24.0.3:473-500
#[test]
fn payments_at_the_tip_prints_core_keys_in_order() {
    let rig = rig();
    let p = params(false);
    let tip = &rig.chain.blocks[9];
    let out = ok(&rig, "masternode payments", "[]");
    let payee = rig.chain.payees[&9].pro_tx_hash;
    let expected = format!(
        r#"[{{"height":9,"blockhash":"{}","amount":1100,"masternodes":[{{"proTxHash":"{payee}","amount":1100,"payees":[{{"address":"","script":"6a","amount":100}},{{"address":"{}","script":"{}","amount":1000}}]}}]}}]"#,
        tip.hash(),
        script_address_text(&p2pkh(9), &p).unwrap(),
        hex(&p2pkh(9)),
    );
    assert_eq!(out, expected);
    assert_eq!(*rig.lookup.waits.lock().unwrap(), 1);
    assert_eq!(*rig.superblocks.checks.lock().unwrap(), [9]);
    let at_tip = format!(r#"["{}"]"#, tip.hash());
    assert_eq!(ok(&rig, "masternode payments", &at_tip), out);
    assert_eq!(ok(&rig, "masternode payments", &format!(r#"["{}",null]"#, tip.hash())), out);
    assert_eq!(ok(&rig, "masternode payments", &format!(r#"["{}",-1]"#, tip.hash())), out);
}

fn heights(rig: &Rig, params: &str) -> Vec<i64> {
    match call(rig, "masternode payments", params).unwrap() {
        UniValue::Arr(items) => items
            .iter()
            .map(|item| {
                let UniValue::Obj(fields) = item else {
                    panic!()
                };
                fields[0].1.get_int64().unwrap()
            })
            .collect(),
        other => panic!("{}", other.write()),
    }
}

/// A positive count walks forward to the tip, a negative one back to block 1, then reverses.
// Core: rpc/masternode.cpp v24.0.3:420-522
#[test]
fn payments_walks_count_blocks_either_way() {
    let rig = rig();
    let at = |h: usize, count: &str| format!(r#"["{}",{count}]"#, rig.chain.blocks[h].hash());
    assert_eq!(heights(&rig, &at(5, "3")), [5, 6, 7]);
    assert_eq!(heights(&rig, &at(5, "-3")), [3, 4, 5]);
    assert_eq!(heights(&rig, &at(8, "5")), [8, 9]);
    assert_eq!(heights(&rig, &at(3, "-9")), [1, 2, 3]);
    assert_eq!(heights(&rig, &at(1, "-2")), [1]);
    assert_eq!(heights(&rig, &at(1, "-9223372036854775808")), [1]);
    assert_eq!(heights(&rig, &at(5, "0")), Vec::<i64>::new());
    assert_eq!(heights(&rig, &at(0, "1")), Vec::<i64>::new());
    assert_eq!(heights(&rig, &at(0, "-5")), Vec::<i64>::new());
    let fees: Vec<_> = rig.chain.entries.lock().unwrap().iter().map(|e| (e.0, e.1)).collect();
    assert!(
        fees.contains(&(4, 70))
            && fees.iter().all(|&(h, f)| f
                == if h == 4 {
                    70
                } else {
                    0
                })
    );
}

// Core: rpc/masternode.cpp v24.0.3:399-412, :420, :428-430
#[test]
fn payments_errors_are_cores() {
    let (mut chain, lookup) = funded();
    chain.unreadable = Some(chain.blocks[6].hash());
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    let p = |params: &str| err(&rig, "masternode payments", params);
    let unknown = format!(r#"["{}"]"#, BlockHash::from([0xab; 32]));
    assert_eq!(p(&unknown), (RPC_INVALID_ADDRESS_OR_KEY, "Block not found".into()));
    let header_only = format!(r#"["{}"]"#, BlockHash::from([0xee; 32]));
    assert_eq!(p(&header_only), (RPC_INVALID_PARAMETER, "Block is not in main chain".into()));
    assert_eq!(
        p(&format!(r#"["{}",1]"#, BlockHash::from([0xee; 32]))).1,
        "Block is not in main chain"
    );
    assert_eq!(
        p(r#"["00"]"#),
        (RPC_INVALID_PARAMETER, "blockhash must be of length 64 (not 2, for '00')".into())
    );
    let unknown_bad_count = format!(r#"["{}",9223372036854775808]"#, BlockHash::from([0xab; 32]));
    assert_eq!(p(&unknown_bad_count).1, "Block not found");
    let tip = rig.chain.blocks[9].hash();
    assert_eq!(p(&format!(r#"["{tip}",9223372036854775808]"#)).1, "JSON integer out of range");
    let unreadable = format!(r#"["{}",-2]"#, rig.chain.blocks[7].hash());
    assert_eq!(p(&unreadable), (RPC_INTERNAL_ERROR, "Can't read block from disk".into()));
}

/// Without a txindex a spent output found nowhere fails the walk; one in the mempool still
/// counts.
// Core: rpc/masternode.cpp v24.0.3:447-464
#[test]
fn payments_without_a_txindex_reads_the_mempool_only() {
    let (chain, mut lookup) = funded();
    let funding = lookup.txindex.take().unwrap();
    let at_4 = format!(r#"["{}"]"#, chain.blocks[4].hash());
    let at_3 = format!(r#"["{}"]"#, chain.blocks[3].hash());
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    let refused = (
        RPC_MISC_ERROR,
        "Unable to calculate block fees: previous transaction not found. Use -txindex to enable \
         historical transaction queries"
            .to_owned(),
    );
    assert_eq!(err(&rig, "masternode payments", &at_4), refused);
    assert_eq!(heights(&rig, &at_3), [3]);
    let (chain, _) = funded();
    let pooled = FakeLookup {
        mempool: funding,
        ..Default::default()
    };
    let rig = rig_of(chain, FakeSuperblocks::default(), pooled);
    assert_eq!(heights(&rig, &at_4), [4]);
    assert_eq!(rig.chain.entries.lock().unwrap()[0], (4, 70, true));
}

/// An input past its transaction's outputs is Core's internal error.
// Core: rpc/masternode.cpp v24.0.3:458-461
#[test]
fn payments_refuses_a_missing_previous_output() {
    let (mut chain, lookup) = funded();
    let funding = &lookup.txindex.as_ref().unwrap()[0];
    let bad = spend(&[OutPoint::new(txid(funding), 2)], &[1]);
    chain.blocks[5] = block(5, &[bad]);
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    let at = format!(r#"["{}"]"#, rig.chain.blocks[5].hash());
    assert_eq!(
        err(&rig, "masternode payments", &at),
        (RPC_INTERNAL_ERROR, "Unable to calculate block fees: previous output not found".into())
    );
}

/// The superblock check `FillBlockPayments` makes runs at each listed block's height.
#[test]
fn payments_checks_the_superblock_at_each_block() {
    let rig = rig();
    let at = format!(r#"["{}",-3]"#, rig.chain.blocks[6].hash());
    heights(&rig, &at);
    assert_eq!(*rig.superblocks.checks.lock().unwrap(), [6, 5, 4]);
}

/// With no tip there is nothing to walk.
#[test]
fn payments_without_a_tip_is_empty() {
    let rig = rig_of(FakeChain::default(), FakeSuperblocks::default(), FakeLookup::default());
    assert_eq!(ok(&rig, "masternode payments", "[]"), "[]");
}

/// An asset unlock (fee 1000, `trailing` extra payload bytes) paying one output.
fn asset_unlock(trailing: usize) -> Transaction {
    let mut payload = vec![2];
    payload.extend(7u64.to_le_bytes());
    payload.extend(1_000u32.to_le_bytes());
    payload.extend(100u32.to_le_bytes());
    payload.extend([0xab; 32]);
    payload.extend([0; 96]);
    payload.extend(vec![0; trailing]);
    Transaction::new(
        3,
        TxType::AssetUnlock,
        Vec::new(),
        vec![TxOut::from_duffs(5, vec![0x51].into())],
        0,
        payload,
    )
}

/// An asset unlock adds its payload's fee, with no input lookup; a payload `GetTxPayload` can't
/// read to its end is Core's `CHECK_NONFATAL(payload)`.
// Core: rpc/masternode.cpp v24.0.3:443-447
#[test]
fn payments_takes_an_asset_unlocks_fee_from_its_payload() {
    let (mut chain, lookup) = funded();
    chain.blocks[5] = block(5, &[asset_unlock(0)]);
    chain.blocks[6] = block(6, &[asset_unlock(1)]);
    let rig = rig_of(chain, FakeSuperblocks::default(), lookup);
    heights(&rig, &format!(r#"["{}"]"#, rig.chain.blocks[5].hash()));
    assert_eq!(rig.chain.entries.lock().unwrap().last(), Some(&(5, 1_000, true)));
    let (code, message) =
        err(&rig, "masternode payments", &format!(r#"["{}"]"#, rig.chain.blocks[6].hash()));
    assert_eq!(code, RPC_MISC_ERROR);
    assert!(message.starts_with("Internal bug detected: payload\n"), "{message}");
}
