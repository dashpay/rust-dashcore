//! The handlers' own rules. The DIFF against dashd is in rdashd/tests/rpc_diff.rs.

use std::sync::Mutex;

use dash_consensus::primitives::{OutPoint, TxHash, TxIn, TxOut};
use dash_primitives::BlockHash;

use super::*;
use crate::descriptor::ParsedDescriptor;
use crate::indexes::{BlockFilterRead, FilterHeaders, IndexSummary, RetrievedTx};
use crate::request::{find_value, get_obj};
use crate::testutil::regtest;

const TPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";

fn args(json: &str) -> UniValue {
    UniValue::read(json.as_bytes()).expect("JSON")
}

fn psbt_of(reply: &UniValue) -> Psbt {
    Psbt::from_base64(reply.get_str().unwrap()).ok().unwrap()
}

/// A txindex and a mempool of one transaction each at most, and the reads made of them.
#[derive(Default)]
struct Lookup {
    indexed: Option<Tx>,
    pooled: Option<Tx>,
    fails: bool,
    calls: Mutex<Vec<&'static str>>,
}

impl TxLookup for Lookup {
    fn txindex_ready(&self) -> Option<bool> {
        self.calls.lock().unwrap().push("ready");
        Some(true)
    }

    fn get_transaction(&self, _: Option<&BlockHash>, _: &TxHash) -> Option<RetrievedTx> {
        unreachable!()
    }

    fn try_find_tx(&self, txid: &TxHash) -> Result<Option<(Arc<Transaction>, BlockHash)>, String> {
        self.calls.lock().unwrap().push("txindex");
        if self.fails {
            return Err("the index cannot be read".into());
        }
        let tx = self.indexed.as_ref().filter(|tx| tx.txid() == *txid);
        Ok(tx.map(|tx| (Arc::new(tx.to_mutable()), BlockHash::from([1; 32]))))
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

fn update_with(lookup: &Lookup, params: &UniValue) -> Result<UniValue, RpcError> {
    let pooled = |txid: &TxHash| {
        lookup.calls.lock().unwrap().push("mempool");
        lookup
            .pooled
            .as_ref()
            .filter(|tx| tx.txid() == *txid)
            .map(|tx| Arc::new(Tx::new(tx.to_mutable())))
    };
    utxoupdatepsbt(lookup, &pooled, &regtest(), params)
}

fn paying(script: &[u8]) -> Tx {
    let input = TxIn::new(OutPoint::new(TxHash::from([9; 32]), 0), vec![0x51].into(), u32::MAX);
    let output = TxOut::from_duffs(5000, script.to_vec().into());
    Tx::new(Transaction::new(2, TxType::Spend, vec![input], vec![output], 0, Vec::new()))
}

/// `createpsbt` of output 0 of each transaction, paying each script.
fn blank(spent: &[&Tx], scripts: &[&[u8]]) -> String {
    let inputs = spent
        .iter()
        .map(|tx| TxIn::new(OutPoint::new(tx.txid(), 0), Vec::new().into(), u32::MAX))
        .collect();
    let outputs = scripts.iter().map(|s| TxOut::from_duffs(1000, s.to_vec().into())).collect();
    let tx = Transaction::new(2, TxType::Spend, inputs, outputs, 0, Vec::new());
    to_base64(&Psbt::new(tx)).get_str().unwrap().to_owned()
}

// Core: test/functional/rpc_psbt.py; test/functional/data/rpc_psbt.json
#[test]
fn createpsbt_gives_cores_vector() {
    let all = args(include_str!("../../../../dash-signing/tests/data/rpc_psbt.json"));
    let creators = get_array(find_value(get_obj(&all).unwrap(), "creator")).unwrap();
    assert!(!creators.is_empty());
    for case in creators {
        let field = |name: &str| find_value(get_obj(case).unwrap(), name).clone();
        let (inputs, outputs) = (field("inputs"), field("outputs"));
        let tx = construct_transaction(&regtest(), &inputs, &outputs, &UniValue::Null);
        let psbt = Psbt::new(tx.unwrap());
        assert_eq!(to_base64(&psbt), field("result"));
    }
}

/// The fee counts only while each amount and each sum is in range, up to the largest integers.
// Core: rpc/rawtransaction.cpp:1423-1432, 1585-1598
#[test]
fn fees_need_amounts_in_range() {
    let max = dash_consensus::MAX_MONEY;
    assert_eq!(add_amount(Some(1), max - 1), Some(max));
    assert_eq!(add_amount(None, 1), None);
    for (total, value) in [(1, max), (1, i64::MAX), (1, -1), (0, i64::MIN)] {
        assert_eq!(add_amount(Some(total), value), None, "{total} {value}");
    }
}

/// A join keeps each input's and output's data beside it, in order, without the signatures, under
/// the highest version and the lowest lock time; one input twice is refused.
// Core: rpc/rawtransaction.cpp:1845-1922
#[test]
fn joinpsbts_keeps_each_entry_with_its_input() {
    let spent = [paying(&[0x51]), paying(&[0x52])];
    let part = |n: usize, version: i16, lock_time: u32| {
        let input = TxIn::new(OutPoint::new(spent[n].txid(), 0), Vec::new().into(), u32::MAX);
        let output = TxOut::from_duffs(1000 + n as i64, vec![0x51].into());
        let mut psbt = Psbt::new(Transaction::new(
            version,
            TxType::Spend,
            vec![input],
            vec![output],
            lock_time,
            Vec::new(),
        ));
        psbt.inputs[0].sighash_type = Some(n as i32 + 1);
        psbt.outputs[0].redeem_script = vec![n as u8 + 11];
        if n == 1 {
            psbt.inputs[0].final_script_sig = vec![0x51];
        }
        to_base64(&psbt).get_str().unwrap().to_owned()
    };
    let (a, b) = (part(0, 1, 30), part(1, 2, 20));
    let joined = psbt_of(&joinpsbts(&args(&format!(r#"[["{a}", "{b}"]]"#))).unwrap());
    assert_eq!((joined.tx.version(), joined.tx.raw().lock_time()), (2, 20));
    for (n, tx) in spent.iter().enumerate() {
        assert_eq!(joined.tx.inputs()[n].prevout().txid(), tx.txid());
        assert_eq!(joined.tx.outputs()[n].value(), 1000 + n as i64);
        assert_eq!(joined.outputs[n].redeem_script, [n as u8 + 11]);
    }
    assert_eq!(joined.inputs[0].sighash_type, Some(1));
    assert_eq!(joined.inputs[1].sighash_type, None);
    assert!(joined.inputs[1].final_script_sig.is_empty());
    let error = joinpsbts(&args(&format!(r#"[["{a}", "{a}"]]"#))).unwrap_err();
    assert_eq!(
        error.to_object().write(),
        format!(
            r#"{{"code":-8,"message":"Input {}:0 exists in multiple PSBTs"}}"#,
            spent[0].txid()
        )
    );
}

/// The txindex answers first and the mempool only what it misses; a UTXO already there is not
/// looked up, an unknown one stays out, and a store error fails the call.
// Core: rpc/rawtransaction.cpp:283-311
#[test]
fn utxoupdatepsbt_reads_the_txindex_then_the_mempool() {
    let (indexed, pooled, unknown) = (paying(&[0x51]), paying(&[0x52]), paying(&[0x53]));
    let params = |psbt: &str| args(&format!(r#"["{psbt}"]"#));
    let start = blank(&[&indexed, &pooled, &unknown], &[&[0x51]]);
    let mut lookup = Lookup {
        indexed: Some(indexed),
        pooled: Some(pooled),
        ..Lookup::default()
    };
    let reply = update_with(&lookup, &params(&start)).unwrap();
    let known = |reply: &UniValue| {
        psbt_of(reply).inputs.iter().map(|i| i.non_witness_utxo.is_some()).collect::<Vec<_>>()
    };
    assert_eq!(known(&reply), [true, true, false]);
    assert_eq!(
        *lookup.calls.lock().unwrap(),
        ["ready", "txindex", "txindex", "mempool", "txindex", "mempool"]
    );
    lookup.calls.lock().unwrap().clear();
    let again = params(reply.get_str().unwrap());
    let reply = update_with(&lookup, &again).unwrap();
    assert_eq!(known(&reply), [true, true, false]);
    assert_eq!(*lookup.calls.lock().unwrap(), ["ready", "txindex", "mempool"]);

    lookup.fails = true;
    let error = update_with(&lookup, &again).unwrap_err();
    assert_eq!(error.to_object().write(), r#"{"code":-1,"message":"the index cannot be read"}"#);
}

/// Descriptors give scripts and origins to inputs and outputs and never sign, and a hardened
/// public descriptor derives with the secret an earlier one gave.
// Core: rpc/rawtransaction.cpp:1820-1838
#[test]
fn utxoupdatepsbt_adds_what_descriptors_know() {
    let secret = format!("pkh({TPRV}/0h)");
    let parsed = ParsedDescriptor::parse(&secret, &regtest(), false).unwrap();
    let script = parsed.expand(0).unwrap().swap_remove(0);
    let public = parsed.to_string(&regtest());
    let public = public.split('#').next().unwrap();
    assert!(public.starts_with("pkh(tpub"), "{public}");
    let hardened = public.replace("/0h)", "/1h)");
    let next = ParsedDescriptor::parse(&format!("pkh({TPRV}/1h)"), &regtest(), false).unwrap();
    let next_script = next.expand(0).unwrap().swap_remove(0);

    let spent = paying(&script);
    let psbt = blank(&[&spent], &[&next_script, &[0x51]]);
    let lookup = Lookup {
        indexed: Some(spent),
        ..Lookup::default()
    };
    let update =
        |descriptors: &str| update_with(&lookup, &args(&format!(r#"["{psbt}", {descriptors}]"#)));
    let updated = psbt_of(&update(&format!(r#"["{secret}", "{hardened}"]"#)).unwrap());
    assert_eq!(updated.inputs[0].hd_keypaths.len(), 1);
    assert!(updated.inputs[0].partial_sigs.is_empty() && !updated.inputs[0].is_signed());
    let origin = updated.outputs[0].hd_keypaths.values().next().unwrap();
    assert_eq!(origin.path, [0x8000_0001]);
    assert!(updated.outputs[1].hd_keypaths.is_empty());

    let error = update(&format!(r#"["{hardened}", "{secret}"]"#)).unwrap_err();
    assert_eq!(
        error.to_object().write(),
        format!(
            r#"{{"code":-5,"message":"Cannot derive script without private keys: '{hardened}'"}}"#
        )
    );
}
