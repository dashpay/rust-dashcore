//! Chain sessions (ABI 22, node-program O2b-2): the binding's report decoding, and Core-only
//! determinism from Rust: one program run in two sessions in sequence gives byte-identical
//! reports, and so does its suffix after a save/restore round trip. ABI 37 (O2b-5a): TEMPLATE,
//! ISLOCK, the real-signature switch and the evo POST fields, on S0 and on S3/S3is opened from
//! the recorded images in `test-vectors/evo-v24`.
//!
//! Blocks are built before a session starts (the binding refuses the codecs on a session's
//! thread): regtest blocks with an OP_TRUE coinbase, ground with the oracle's X11 header hash.

use dash_oracle_sys::{
    BlockAt, Chain, ChainHash, ChainOp, ChainReport, ChainSession, ChainStart, CheckResult,
    CoreImage, Error, ErrorKind, FlushMode, IsLockRow, IsLockTx, Mineable, Oracle, Pin, RawReport,
    RestartKind, SaveOutcome, SporkState, TipCreditPool,
};
use dash_statedigest::{Header, Record};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Command;

const GENESIS_TIME: i64 = 1417713337;
const REGTEST_BITS: u32 = 0x207fffff;
const COIN: i64 = 100_000_000;
const SPORK_19: i32 = 10018;
const SPORK_OFF: i64 = 4070908800;

/// Schedule S0's options (O2b §2.5) with a large cache.
const ARGS: &[&str] = &[
    "-dip3params=2000:2000",
    "-testactivationheight=v20@2000",
    "-testactivationheight=mn_rr@2000",
    "-vbparams=testdummy:0:999999999999:0:12:9",
    "-par=1",
    "-fastprune",
    "-sporkaddr=yj949n1UH6fDhw6HtVE5VMj2iSTaSWBMcW",
    "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
    "-dbcache=300",
];

/// The prefix's height (past coinbase maturity, 100); programs run an hour after its last block.
const PREFIX: i32 = 110;
const T0: i64 = GENESIS_TIME + PREFIX as i64 * 150 + 3600;

fn oracle() -> Oracle {
    Oracle::new(Pin::V24_0)
}

fn genesis() -> [u8; 32] {
    rpc_order("000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e")
}

fn rpc_order(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[31 - i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn compact(out: &mut Vec<u8>, n: usize) {
    assert!(n < 253);
    out.push(n as u8);
}

/// A version-1 transaction spending `ins` (outpoint, scriptSig) to `outs` (value, script).
fn tx(ins: &[([u8; 32], u32, Vec<u8>)], outs: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut t = 1i32.to_le_bytes().to_vec();
    compact(&mut t, ins.len());
    for (txid, n, script_sig) in ins {
        t.extend(txid);
        t.extend(n.to_le_bytes());
        compact(&mut t, script_sig.len());
        t.extend(script_sig);
        t.extend(u32::MAX.to_le_bytes());
    }
    compact(&mut t, outs.len());
    for (value, script) in outs {
        t.extend(value.to_le_bytes());
        compact(&mut t, script.len());
        t.extend(script);
    }
    t.extend(0u32.to_le_bytes());
    t
}

/// BIP34's height push: `CScript() << height`.
fn height_push(height: i32) -> Vec<u8> {
    if (1..=16).contains(&height) {
        return vec![0x50 + height as u8];
    }
    let mut num = Vec::new();
    let mut v = height;
    while v > 0 {
        num.push(v as u8);
        v >>= 8;
    }
    if num.last().is_some_and(|b| b & 0x80 != 0) {
        num.push(0);
    }
    let mut out = vec![num.len() as u8];
    out.extend(num);
    out
}

#[derive(Clone, Debug)]
struct Block {
    hash: [u8; 32],
    height: i32,
    header: [u8; 80],
    bytes: Vec<u8>,
    coinbase_txid: [u8; 32],
}

impl Block {
    fn at(&self) -> BlockAt {
        BlockAt(self.height, ChainHash(self.hash))
    }

    /// `submitblock` of the block.
    fn submit(&self) -> ChainOp {
        ChainOp::Block(self.bytes.clone())
    }
}

/// The heights of the blocks built for one test.
#[derive(Default)]
struct Blocks {
    height: HashMap<[u8; 32], i32>,
}

impl Blocks {
    /// A block at `prev`'s height + 1 paying one OP_TRUE output (`tag` makes it unique), then
    /// `txs`, ground to regtest's bits.
    fn make(&mut self, oracle: &Oracle, prev: [u8; 32], tag: u32, txs: &[Vec<u8>]) -> Block {
        let height = if prev == genesis() {
            1
        } else {
            self.height[&prev] + 1
        };
        let mut script_sig = height_push(height);
        script_sig.push(4);
        script_sig.extend(tag.to_le_bytes());
        let coinbase = tx(&[([0; 32], u32::MAX, script_sig)], &[(COIN, vec![0x51])]);
        let all: Vec<&Vec<u8>> = std::iter::once(&coinbase).chain(txs).collect();
        let ids: Vec<[u8; 32]> = all.iter().map(|t| oracle.tx_decode(t).unwrap().txid).collect();
        let (root, mutated) = oracle.merkle_root(&ids).unwrap();
        assert!(!mutated);
        let time = (GENESIS_TIME + i64::from(height) * 150 + i64::from(tag % 97)) as u32;
        let mut header = [0u8; 80];
        header[..4].copy_from_slice(&0x2000_0000i32.to_le_bytes());
        header[4..36].copy_from_slice(&prev);
        header[36..68].copy_from_slice(&root);
        header[68..72].copy_from_slice(&time.to_le_bytes());
        header[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
        let hash = (0u32..)
            .find_map(|nonce| {
                header[76..].copy_from_slice(&nonce.to_le_bytes());
                let hash = oracle.header_decode(&header).unwrap().hash;
                // 0x207fffff: below 0x7fffff followed by 29 zero bytes (big-endian).
                let big_endian: Vec<u8> = hash.iter().rev().copied().collect();
                (big_endian.as_slice() <= [0x7f, 0xff, 0xff].as_slice()).then_some(hash)
            })
            .unwrap();
        let mut bytes = header.to_vec();
        compact(&mut bytes, all.len());
        all.iter().for_each(|t| bytes.extend(*t));
        let block = Block {
            hash,
            height,
            header,
            bytes,
            coinbase_txid: ids[0],
        };
        self.height.insert(hash, height);
        block
    }

    /// `n` blocks on `from`, tagged from `tag`.
    fn chain(&mut self, oracle: &Oracle, from: [u8; 32], n: usize, tag: u32) -> Vec<Block> {
        let mut prev = from;
        (0..n as u32)
            .map(|i| {
                let b = self.make(oracle, prev, tag + i, &[]);
                prev = b.hash;
                b
            })
            .collect()
    }
}

fn session(image: Option<&CoreImage>) -> ChainSession {
    match oracle().chain_session(ARGS, T0, image).unwrap() {
        ChainStart::Started(s) => s,
        ChainStart::Refused(message) => panic!("the load was refused: {message}"),
    }
}

fn tip(r: &ChainReport) -> BlockAt {
    r.post.tip.expect("a live session's tip")
}

fn ok_result(r: &ChainReport) -> &Value {
    r.reply
        .outcome
        .as_ref()
        .unwrap_or_else(|e| panic!("{e:?}: {}", String::from_utf8_lossy(&r.raw.reply)))
}

/// The prefix chain (heights 1 ..= PREFIX) and a program over it that reaches every op: a fork
/// announced headers first that overtakes a main extension, invalidate / reconsider / precious, a
/// spend of a mature coinbase, a ChainLock recorded and enforced, sporks, the flush modes (one
/// labelled), a proposal, both restarts and an activation.
struct World {
    prefix: Vec<Block>,
    /// Three blocks on the prefix's top.
    main: Vec<Block>,
    /// Five blocks on the prefix's second-to-top block: one more than `main` at its top.
    fork: Vec<Block>,
    /// On `main`'s top (equal work with `fork`'s), spending the first coinbase.
    spending: Block,
    /// On `spending`, after its ChainLock: the active chain's work is the most (no tie at a load).
    after: Block,
    program: Vec<ChainOp>,
}

fn world() -> World {
    let oracle = oracle();
    let mut blocks = Blocks::default();
    let prefix = blocks.chain(&oracle, genesis(), PREFIX as usize, 0);
    let main = blocks.chain(&oracle, prefix[PREFIX as usize - 1].hash, 3, 0x100);
    let fork = blocks.chain(&oracle, prefix[PREFIX as usize - 2].hash, 5, 0x200);
    let spend = tx(&[(prefix[0].coinbase_txid, 0, Vec::new())], &[(COIN - 1000, vec![0x51])]);
    let spending = blocks.make(&oracle, main[2].hash, 0x300, &[spend]);
    let after = blocks.make(&oracle, spending.hash, 0x400, &[]);
    let proposal = blocks.make(&oracle, after.hash, 0x500, &[]);
    let mut program: Vec<ChainOp> = main.iter().map(Block::submit).collect();
    program.extend(fork.iter().map(|b| ChainOp::Header(b.header)));
    program.extend(fork.iter().map(Block::submit));
    program.extend([
        ChainOp::Invalidate(fork[1].hash),
        ChainOp::Reconsider {
            hash: fork[1].hash,
            ignore_chainlocks: false,
        },
        ChainOp::Precious(main[2].hash),
        ChainOp::Spork {
            id: SPORK_19,
            value: 0,
        },
        spending.submit(),
        ChainOp::ClRecord {
            height: spending.height,
            hash: spending.hash,
            sig: [0; 96],
        },
        ChainOp::ClEnforce,
        after.submit(),
        ChainOp::SetTime(T0 + 60),
        ChainOp::Flush {
            mode: FlushMode::IfNeeded,
            label: String::new(),
        },
        ChainOp::Flush {
            mode: FlushMode::IndexOnly,
            label: "mirror".into(),
        },
        ChainOp::Proposal(proposal.bytes.clone()),
        ChainOp::Restart(RestartKind::Clean),
        ChainOp::Flush {
            mode: FlushMode::Always,
            label: String::new(),
        },
        ChainOp::Restart(RestartKind::Kill),
        ChainOp::Spork {
            id: SPORK_19,
            value: SPORK_OFF,
        },
        ChainOp::Activate,
    ]);
    World {
        prefix,
        main,
        fork,
        spending,
        after,
        program,
    }
}

/// Connect the prefix to a session at genesis: every report.
fn connect_prefix(s: &mut ChainSession, w: &World) -> Vec<RawReport> {
    w.prefix
        .iter()
        .map(|b| {
            let r = s.step(&b.submit()).unwrap();
            assert_eq!(ok_result(&r), &Value::Null, "prefix block {}", b.height);
            assert_eq!(tip(&r), b.at());
            r.raw
        })
        .collect()
}

/// A fresh session from genesis with the prefix connected, then the program: every report.
fn run_from_genesis(w: &World) -> Vec<RawReport> {
    let mut s = session(None);
    let mut out = connect_prefix(&mut s, w);
    out.extend(w.program.iter().map(|op| s.step(op).unwrap().raw));
    out
}

/// The reports up to (not including) the first tainted one (O2b D30).
fn untainted(reports: &[RawReport]) -> Vec<RawReport> {
    reports.iter().take_while(|r| !ChainReport::decode((*r).clone()).tainted()).cloned().collect()
}

#[test]
fn one_program_in_two_sessions_gives_identical_reports() {
    let w = world();
    let first = run_from_genesis(&w);
    let second = run_from_genesis(&w);
    assert_eq!(first.len(), second.len());
    let n = untainted(&first).len();
    assert_eq!(n, untainted(&second).len(), "the taint is at the same step");
    // The program is built so that no tie-break decides it.
    if let Some(r) = first.get(n) {
        panic!("step {n} was tainted: {}", String::from_utf8_lossy(&r.post));
    }
    for (i, (a, b)) in first.iter().zip(&second).enumerate() {
        assert_eq!(a, b, "step {i} differs");
    }
}

#[test]
fn reports_decode_into_the_ops_effects() {
    let w = world();
    let reports: Vec<ChainReport> =
        run_from_genesis(&w).into_iter().map(ChainReport::decode).collect();
    let program = &reports[PREFIX as usize..];
    let by_op = |pick: fn(&ChainOp) -> bool| -> Vec<&ChainReport> {
        w.program.iter().zip(program).filter(|(op, _)| pick(op)).map(|(_, r)| r).collect()
    };
    // submitblock: null on acceptance, the BlockChecked signal, records in O8's grammar, the tip.
    let first = &program[0];
    assert_eq!(ok_result(first), &Value::Null);
    assert_eq!(first.reply.checked.len(), 1);
    assert_eq!(
        (first.reply.checked[0].0, first.reply.checked[0].1),
        (ChainHash(w.main[0].hash), CheckResult::Valid)
    );
    assert!(!first.records.is_empty());
    assert_eq!(tip(first), w.main[0].at());
    assert!(first.events.iter().any(|e| e.name == "UpdatedBlockTip"), "{:?}", first.events);
    // submitheader: null; the best header is the fork's once it has more work than the tip.
    let headers = by_op(|op| matches!(op, ChainOp::Header(_)));
    assert!(headers.iter().all(|r| ok_result(r).is_null()));
    assert_eq!(headers[4].post.best_header, Some(Some(w.fork[4].at())));
    let blocks = by_op(|op| matches!(op, ChainOp::Block(_)));
    assert_eq!(tip(blocks[7]), w.fork[4].at(), "the fork overtakes");
    let [invalidate] = by_op(|op| matches!(op, ChainOp::Invalidate(_)))[..] else {
        panic!()
    };
    assert_eq!(tip(invalidate), w.main[2].at());
    let [reconsider] = by_op(|op| matches!(op, ChainOp::Reconsider { .. }))[..] else {
        panic!()
    };
    assert_eq!(tip(reconsider), w.fork[4].at());
    // The spend matures (height PREFIX + 4 > 100) but only ties the fork's work: kept aside.
    assert_eq!(ok_result(blocks[8]), &json!("inconclusive"));
    assert_eq!(tip(blocks[8]), w.fork[4].at());
    // A spork: signed, and its state in POST.
    let sporks = by_op(|op| matches!(op, ChainOp::Spork { .. }));
    assert_eq!(ok_result(sporks[0]), &json!(true));
    assert!(sporks[0].post.sporks.as_ref().unwrap().contains(&SporkState(SPORK_19, 0, true)));
    // The ChainLock on the spend is the best one, and enforcing it moves the tip there.
    let [enforce] = by_op(|op| matches!(op, ChainOp::ClEnforce))[..] else {
        panic!()
    };
    assert_eq!(enforce.post.best_cl, Some(Some(w.spending.at())));
    assert_eq!(tip(enforce), w.spending.at());
    // The labelled index-only flush is booked under its label.
    let flushes = by_op(|op| matches!(op, ChainOp::Flush { .. }));
    assert_eq!(
        flushes[1].post.flush_delta.index_only.get("mirror"),
        Some(&1),
        "{:?}",
        flushes[1].post.flush_delta
    );
    // A proposal on the tip.
    let [proposal] = by_op(|op| matches!(op, ChainOp::Proposal(_)))[..] else {
        panic!()
    };
    assert_eq!(ok_result(proposal), &Value::Null, "{:?}", proposal.reply);
    // Restarts report the storage they load and come back at the tip.
    for r in by_op(|op| matches!(op, ChainOp::Restart(_))) {
        let persisted = r.post.persisted.as_ref().expect("a restart's persisted image");
        assert!(persisted.index_entries > PREFIX as u64);
        assert_eq!(ok_result(r)["status"], json!("success"));
        assert_eq!(tip(r), w.after.at());
    }
    // Every live POST carries the full state.
    for r in &reports {
        assert!(!r.post.down);
        assert!(r.post.utxo.unwrap().txouts > 0);
        assert!(r.post.tips.as_ref().is_some_and(|t| !t.is_empty()));
        assert!(r.post.deployments.as_ref().is_some_and(Value::is_object));
        assert!(r.post.ibd.is_some() && r.post.index.is_some() && r.post.flushes.is_some());
    }
}

#[test]
fn a_restored_image_replays_the_suffix_identically() {
    let w = world();
    // Saved once the ChainLocked chain has the most work (no equal-work rival for a reloaded
    // index, whose blocks all share sequence id 0, to tie on); the suffix sets the clock first.
    let program = &w.program;
    let split = program.iter().position(|op| *op == w.after.submit()).unwrap() + 1;
    assert!(matches!(program[split], ChainOp::SetTime(_)));
    let mut s = session(None);
    connect_prefix(&mut s, &w);
    for op in &program[..split] {
        s.step(op).unwrap();
    }
    let SaveOutcome::Saved(image) = s.save().unwrap() else {
        panic!("the save reloads")
    };
    // Both restores run at one clock, so that their reports can be equal byte for byte.
    let restore = |s: &mut ChainSession| -> ChainReport {
        s.step(&ChainOp::SetTime(T0)).unwrap();
        let restored = s.restore(&image).unwrap();
        assert!(restored.post.persisted.is_some());
        assert_eq!(ok_result(&restored)["status"], json!("success"));
        restored
    };
    let suffix = |s: &mut ChainSession| -> Vec<RawReport> {
        program[split..].iter().map(|op| s.step(op).unwrap().raw).collect()
    };
    let spork_19 = |r: &ChainReport| {
        *r.post.sporks.as_ref().unwrap().iter().find(|s| s.0 == SPORK_19).unwrap()
    };
    let saved = restore(&mut s);
    assert_eq!(spork_19(&saved), SporkState(SPORK_19, 0, true), "the image holds spork 19 on");
    let first = suffix(&mut s);
    if let Some(r) = first.get(untainted(&first).len()) {
        panic!("a suffix step was tainted: {}", String::from_utf8_lossy(&r.post));
    }
    // Storage durably differs from the image (Sol r1 #1): the suffix ends with spork 19 off,
    // and a CLEAN restart stores that.
    let stored = s.step(&ChainOp::Restart(RestartKind::Clean)).unwrap();
    assert_eq!(spork_19(&stored), SporkState(SPORK_19, SPORK_OFF, false));
    // The restore loads the image, not the storage: the same report as the first restore, so
    // spork 19 is on again.
    let restored = restore(&mut s);
    assert_eq!(spork_19(&restored), SporkState(SPORK_19, 0, true), "the restore ignored the image");
    assert_eq!(restored.raw, saved.raw, "two restores of one image differ");
    let second = suffix(&mut s);
    for (i, (a, b)) in first.iter().zip(&second).enumerate() {
        assert_eq!(a, b, "suffix step {i} after the restore differs");
    }
    drop(s);
    // A new session on the image starts at the image's tip.
    let mut fresh = session(Some(&image));
    let r = fresh.step(&ChainOp::Activate).unwrap();
    assert_eq!(tip(&r), w.after.at());
}

/// Core reports a tie once, on the op that fired it (or the first after a load that had no
/// report): the session's latch and the image's stamp keep it (O2b-2 Opus-h r1 F1).
#[test]
fn a_tie_taints_the_session_until_a_clean_restore() {
    let w = world();
    let mut s = session(None);
    connect_prefix(&mut s, &w);
    let SaveOutcome::Saved(clean) = s.save().unwrap() else {
        panic!("the save reloads")
    };
    assert!(!clean.tainted());
    // Through the spend: it ties the fork's top in work, and arrived later, so in the session
    // the fork stays the tip by sequence id.
    let tied = w.program.iter().position(|op| *op == w.spending.submit()).unwrap() + 1;
    for op in &w.program[..tied] {
        assert!(!s.step(op).unwrap().tainted());
    }
    assert_eq!(s.tainted_since(), None);
    // A reloaded index gives every block sequence id 0: the address order picks the tip.
    let restart = s.step(&ChainOp::Restart(RestartKind::Clean)).unwrap();
    assert!(restart.post.tie.contains(&2), "{:?}", restart.post.tie);
    let since = PREFIX as u64 + tied as u64;
    assert_eq!(s.tainted_since(), Some(since), "the restart's report");
    assert!(!s.step(&ChainOp::Activate).unwrap().tainted(), "Core reports the tie once");
    assert_eq!(s.tainted_since(), Some(since), "the latch holds");
    let SaveOutcome::Saved(tied_image) = s.save().unwrap() else {
        panic!("the save reloads")
    };
    assert!(tied_image.tainted());
    assert!(s.step(&ChainOp::Activate).unwrap().tainted(), "the save's reload carried its ties");
    // A refused frame keeps the carried ties, and the latch.
    let SaveOutcome::Saved(_) = s.save().unwrap() else {
        panic!("the save reloads")
    };
    assert_eq!(s.step_frame(&[17]).unwrap_err().kind, ErrorKind::Argument);
    assert!(s.step(&ChainOp::Activate).unwrap().tainted(), "carried past a refused frame");
    // A restore reports its own load's ties; only a clean image's clean restore clears the latch.
    let restored = s.restore(&tied_image).unwrap();
    assert!(restored.post.tie.contains(&2), "{:?}", restored.post.tie);
    assert!(s.tainted_since().is_some());
    // Once the spend's chain has the most work, a load ties no more, but the state is still
    // what the tie decided: the image is stamped, and its clean restore keeps the latch. (The
    // block's own step may tie or not, as the address order of the restore's tip picked.)
    s.step(&w.after.submit()).unwrap();
    let SaveOutcome::Saved(later) = s.save().unwrap() else {
        panic!("the save reloads")
    };
    assert!(later.tainted());
    let restored = s.restore(&later).unwrap();
    assert!(!restored.tainted(), "{:?}", restored.post.tie);
    assert!(s.tainted_since().is_some(), "a tainted image's restore");
    assert!(!s.restore(&clean).unwrap().tainted());
    assert_eq!(s.tainted_since(), None);
    drop(s);
    // A session from the tied image: latched from its start; its first report carries the
    // load's ties, the next says nothing.
    let mut fresh = session(Some(&tied_image));
    assert_eq!(fresh.tainted_since(), Some(0));
    assert!(fresh.step(&ChainOp::Activate).unwrap().tainted());
    assert!(!fresh.step(&ChainOp::Activate).unwrap().tainted());
    assert_eq!(fresh.tainted_since(), Some(0));
    drop(fresh);
    // A session from the clean image is not.
    let mut fresh = session(Some(&clean));
    assert!(!fresh.step(&ChainOp::Activate).unwrap().tainted());
    assert_eq!(fresh.tainted_since(), None);
}

#[test]
fn a_refused_load_leaves_the_session_down_until_a_good_restart() {
    let w = world();
    let mut s = session(None);
    connect_prefix(&mut s, &w);
    let SaveOutcome::Saved(image) = s.save().unwrap() else {
        panic!()
    };
    // VerifyLoadedChainstate refuses a tip more than 2 h ahead of the clock.
    s.step(&ChainOp::SetTime(T0 - 4 * 3600)).unwrap();
    let refused = s.step(&ChainOp::Restart(RestartKind::Clean)).unwrap();
    assert!(refused.post.down);
    assert_eq!(ok_result(&refused)["status"], json!("failure"));
    let restart_message = ok_result(&refused)["message"].as_str().expect("the load's message");
    assert_eq!(refused.post.tip, None);
    let down = s.step(&w.prefix[0].submit()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&down.raw.reply),
        r#"{"checked":[],"error":{"code":null,"message":"session-down"}}"#
    );
    let error = down.reply.outcome.unwrap_err();
    assert_eq!((error.code, error.message.as_str()), (None, "session-down"));
    assert!(matches!(s.save().unwrap(), SaveOutcome::Down));
    s.step(&ChainOp::SetTime(T0)).unwrap();
    let back = s.step(&ChainOp::Restart(RestartKind::Kill)).unwrap();
    assert!(!back.post.down);
    assert_eq!(tip(&back).0, PREFIX);
    // A save whose reload is refused still gives the image, and leaves the session down; a
    // restore of it at a good clock brings it back.
    s.step(&ChainOp::SetTime(T0 - 4 * 3600)).unwrap();
    let SaveOutcome::ReloadRefused(refused_image, message) = s.save().unwrap() else {
        panic!("the reload is refused")
    };
    // The load's own refusal, as RESTART and chain_session's Refused give it (Sol r1 #2):
    // the same tip and clock, the same text.
    assert!(message.contains("future"), "{message}");
    assert_eq!(message, restart_message);
    assert!(s.step(&ChainOp::Activate).unwrap().post.down);
    s.step(&ChainOp::SetTime(T0)).unwrap();
    let restored = s.restore(&refused_image).unwrap();
    assert!(!restored.post.down);
    assert_eq!(tip(&restored).0, PREFIX);
    drop(s);
    // oracle_chain_new: the load's message, and no session is left behind.
    match oracle().chain_session(ARGS, T0 - 4 * 3600, Some(&image)).unwrap() {
        ChainStart::Refused(message) => assert_eq!(message, restart_message),
        ChainStart::Started(_) => panic!("the load was accepted"),
    }
    drop(session(Some(&image)));
}

#[test]
fn frames_the_shim_refuses_run_nothing() {
    let mut s = session(None);
    let kind = |frame: &[u8], s: &mut ChainSession| s.step_frame(frame).unwrap_err().kind;
    assert_eq!(kind(&[17], &mut s), ErrorKind::Argument, "an unknown tag");
    assert_eq!(kind(&[7, 0], &mut s), ErrorKind::Trailing, "bytes after ACTIVATE");
    assert_eq!(kind(&[4, 1, 2], &mut s), ErrorKind::Decode, "a short hash");
    let label = ChainOp::Flush {
        mode: FlushMode::Always,
        label: "\u{e9}".into(),
    };
    assert_eq!(s.step(&label).unwrap_err().kind, ErrorKind::Argument, "a label that is not ASCII");
    assert_eq!(s.step(&ChainOp::SetTime(0)).unwrap_err().kind, ErrorKind::Argument);
    // The session is still usable, and nothing ran: no flush was booked.
    let r = s.step(&ChainOp::Activate).unwrap();
    assert_eq!(tip(&r).0, 0);
    assert!(r.post.flushes.unwrap().full.is_empty());
}

/// llmq_s with no llmq_S row: the digest of the row count 0 alone.
fn no_llmq_rows() -> ChainHash {
    ChainHash(bitcoin_hashes::sha256::Hash::hash(&[0]).to_byte_array())
}

/// Tag 17, the first free one: the shim refuses it like an unknown tag.
#[test]
fn the_first_free_tag_17_is_refused() {
    let mut s = session(None);
    for frame in [&[17][..], &[17, 0]] {
        assert_eq!(s.step_frame(frame).unwrap_err().kind, ErrorKind::Argument, "{frame:?}");
    }
    let r = s.step(&ChainOp::Activate).unwrap();
    assert_eq!(tip(&r).0, 0);
    assert!(r.post.flushes.expect("POST flushes").full.is_empty());
}

#[test]
fn a_session_excludes_every_other_call_on_its_thread() {
    let oracle = oracle();
    // The network selected before the session, for the session to make Core forget.
    assert!(oracle.chainparams_json(&Chain::regtest()).unwrap().contains("regtest"));
    let s = session(None);
    let live = |e: Error| assert_eq!(e.kind, ErrorKind::SessionLive, "{e}");
    live(oracle.tx_decode(&[0]).unwrap_err());
    live(oracle.chainparams_json(&Chain::regtest()).unwrap_err());
    live(oracle.chain_session(ARGS, T0, None).unwrap_err());
    // Another thread's call waits until the session is dropped.
    let (done, finished) = std::sync::mpsc::channel();
    let other = std::thread::spawn(move || {
        let root = oracle.merkle_root(&[[1; 32]]);
        done.send(()).unwrap();
        root
    });
    assert!(
        finished.recv_timeout(std::time::Duration::from_millis(500)).is_err(),
        "a call ran during the session"
    );
    drop(s);
    finished
        .recv_timeout(std::time::Duration::from_secs(300))
        .expect("the call runs once the session is dropped");
    assert_eq!(other.join().unwrap().unwrap(), ([1; 32], false));
    // The session forgot the network: a chain call selects it again.
    assert!(oracle.chainparams_json(&Chain::regtest()).unwrap().contains("regtest"));
}

#[test]
fn the_shim_refuses_options_a_session_does_not_model() {
    let without_par: Vec<&str> = ARGS.iter().copied().filter(|a| !a.starts_with("-par=")).collect();
    let cases = [
        [&without_par[..], &["-par=0"]].concat(),
        [ARGS, &["-reindex"]].concat(),
        [ARGS, &["-txindex=0", "-disablegovernance", "-prune=1"]].concat(),
        [ARGS, &["-stopatheight=5"]].concat(),
    ];
    for args in cases {
        let e = oracle().chain_session(&args, T0, None).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Argument, "{:?}: {e}", args.last());
    }
    // A message is read whole, however long (Core's own refusal of an unknown option names it).
    let unknown = format!("-{}", "x".repeat(3000));
    let e = oracle().chain_session(&[ARGS, &[unknown.as_str()]].concat(), T0, None).unwrap_err();
    assert!(e.message.ends_with(&unknown[1..]), "{} bytes", e.message.len());
    // Core's own parameter interaction refuses -prune first while -txindex or governance is on
    // (Dash's defaults).
    let e = oracle().chain_session(&[ARGS, &["-prune=550"]].concat(), T0, None).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Exception, "{e}");
    assert!(e.message.contains("-txindex"), "{e}");
    // Nothing is left behind.
    drop(session(None));
}

#[test]
fn the_version_normalizes_out_of_a_report() {
    let mut s = session(None);
    let r = s.step(&ChainOp::Restart(RestartKind::Kill)).unwrap();
    let Some(Record::Header(header)) = r.records.first() else {
        panic!(
            "a load's report opens with the StateDigest header: {}",
            String::from_utf8_lossy(&r.raw.records)
        );
    };
    assert!(!header.ver.is_empty() && header.ver != b"*");
    let normalized = r.raw.normalized();
    let again = ChainReport::decode(normalized.clone());
    let Some(Record::Header(n)) = again.records.first() else {
        panic!()
    };
    assert_eq!(
        *n,
        Header {
            ver: b"*".to_vec(),
            ..header.clone()
        },
        "the version alone"
    );
    assert_eq!(again.records[1..], r.records[1..], "only the header's version changes");
    assert_eq!(
        (&normalized.reply, &normalized.events, &normalized.post),
        (&r.raw.reply, &r.raw.events, &r.raw.post)
    );
    assert_eq!(normalized.normalized(), normalized, "idempotent");
}

/// The child of [`a_failed_teardown_poisons_the_pin`]: runs only with `O2B_POISON_CHILD` set.
#[test]
fn a_failed_teardown_poisons_the_pin_child() {
    let Ok(path) = std::env::var("O2B_POISON_CHILD") else {
        return;
    };
    let oracle = oracle();
    if path == "free" {
        // The fault is read at teardown only: the session starts.
        drop(session(None));
    } else {
        // A refused option's start is torn down too.
        let args = [ARGS, &["-reindex"]].concat();
        let e = oracle.chain_session(&args, T0, None).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Exception, "{e}");
        assert!(e.message.starts_with("teardown failed"), "{e}");
    }
    let poisoned = |e: Error| assert_eq!(e.kind, ErrorKind::Poisoned, "{e}");
    poisoned(oracle.merkle_root(&[[1; 32]]).unwrap_err());
    poisoned(oracle.chain_session(ARGS, T0, None).unwrap_err());
    println!("POISONED");
    // The leaked session's script-check threads may still run: end without Core's static
    // destructors.
    use std::io::Write;
    std::io::stdout().flush().unwrap();
    unsafe extern "C" {
        fn _exit(status: i32) -> !;
    }
    unsafe { _exit(0) }
}

/// A teardown that fails (at drop, or after a start) leaves Core's state unknown: every later
/// call of the pin fails with `Poisoned`.
#[test]
fn a_failed_teardown_poisons_the_pin() {
    for path in ["free", "start"] {
        // The leaked session's data directory goes into a directory removed afterwards.
        let tmp = std::env::temp_dir().join(format!("o2b-poison-{}-{path}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_failed_teardown_poisons_the_pin_child", "--nocapture"])
            .env("O2B_POISON_CHILD", path)
            .env("DASH_ORACLE_FAULT_TEARDOWN", "1")
            .env("TMPDIR", &tmp)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&tmp).unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success(),
            "{path}: {stdout}{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(stdout.contains("POISONED"), "{path}: {stdout}");
    }
}

// ABI 37 (O2b-5a): TEMPLATE, ISLOCK, the real-signature switch and the evo POST fields.

/// The POST fields S0's reports carry from ABI 37 on.
const ABI_37_POST: &[&str] =
    &["credit_pool", "ehf", "is_locks", "llmq_due", "llmq_s", "mineable", "mn_meta", "mnl"];
/// O2b-5a's five ABI 37 POST fields, which [`S3_POST_KAT`] hashes.
const ABI_37_EVO_POST: &[&str] = &["credit_pool", "ehf", "is_locks", "mn_meta", "mnl"];

/// A POST (one canonical JSON object) without its top-level keys in `drop`.
fn without_keys(post: &[u8], drop: &[&str]) -> Vec<u8> {
    assert_eq!((post.first(), post.last()), (Some(&b'{'), Some(&b'}')), "an object");
    let mut members = Vec::new();
    let (mut depth, mut in_string, mut escaped, mut start) = (0, false, false, 1);
    for (i, &c) in post.iter().enumerate() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 && i > start {
                    members.push(&post[start..i]);
                }
            }
            b',' if depth == 1 => {
                members.push(&post[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    let kept: Vec<&[u8]> = members
        .into_iter()
        .filter(|m| !drop.iter().any(|key| m.starts_with(format!("\"{key}\":").as_bytes())))
        .collect();
    [&b"{"[..], &kept.join(&b","[..]), b"}"].concat()
}

fn sha256_hex(bytes: &[u8]) -> String {
    bitcoin_hashes::sha256::Hash::hash(bytes).to_string()
}

/// One step's line of the S0 golden: the sha256 of its reply, normalized records, events and POST
/// without the ABI 37 fields.
fn golden_line(i: usize, raw: &RawReport) -> String {
    let normalized = raw.normalized();
    format!(
        "{i} {} {} {} {}",
        sha256_hex(&normalized.reply),
        sha256_hex(&normalized.records),
        sha256_hex(&normalized.events),
        sha256_hex(&without_keys(&normalized.post, ABI_37_POST))
    )
}

#[test]
fn a_post_loses_only_the_named_keys() {
    let post = br#"{"a":[1,{"mnl":2}],"ehf":[[13,650]],"m":"x,\"}","mnl":null,"z":{}}"#;
    assert_eq!(without_keys(post, &["ehf", "mnl"]), br#"{"a":[1,{"mnl":2}],"m":"x,\"}","z":{}}"#);
    assert_eq!(without_keys(post, &[]), post);
    assert_eq!(without_keys(br#"{"mnl":1}"#, &["mnl"]), b"{}");
}

/// S0's program (the prefix and every op of [`world`]) reports byte for byte as at ABI 36 with
/// the switch and InstantSend off (O2b-5a): every step's reply, records, events and POST, but
/// the ABI 37 POST fields, whose values read empty on S0, against the golden captured from the
/// ABI 36 shim (tests/data/PROVENANCE.md).
#[test]
fn s0_programs_report_as_at_abi_36() {
    let reports = run_from_genesis(&world());
    let want = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/chain-s0-golden-v24.0.txt"
    ))
    .unwrap();
    let want: Vec<&str> = want.lines().collect();
    assert_eq!(reports.len(), want.len(), "the program's length");
    for (i, (raw, want)) in reports.iter().zip(want).enumerate() {
        assert_eq!(golden_line(i, raw), want, "step {i}: {}", String::from_utf8_lossy(&raw.post));
        let post = ChainReport::decode(raw.clone()).post;
        assert_eq!(
            (post.mnl, post.mn_meta, post.credit_pool, post.ehf, post.is_locks),
            (Some(None), Some(vec![]), Some(TipCreditPool::default()), Some(vec![]), Some(vec![])),
            "step {i}: the ABI 37 fields read empty on S0"
        );
        assert_eq!(
            (post.llmq_s, post.mineable, post.llmq_due),
            (Some(no_llmq_rows()), Some(Mineable::default()), Some(vec![])),
            "step {i}: the ABI 37 LLMQ fields read empty on S0"
        );
    }
}

const SPORK_2: i32 = 10001;
const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";
/// The input clock of an S3 program: the cut's tip time + 3600 (node-l1 `evo_image`).
const S3_CLOCK_OFFSET: i64 = 3600;
const INSTANTSEND: &str = "-oracle-instantsend";
const REAL_SIGS: &str = "-oracle-real-sigs";

/// Schedule S3's recorded cut (test-vectors/evo-v24/S3): its manifest, keys and prefix blocks.
struct Evo {
    manifest_bytes: Vec<u8>,
    manifest: Value,
    keys: Value,
    blocks: Vec<Vec<u8>>,
}

fn evo_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/evo-v24")
}

fn evo() -> &'static Evo {
    static EVO: std::sync::OnceLock<Evo> = std::sync::OnceLock::new();
    EVO.get_or_init(|| {
        let dir = evo_dir();
        let manifest_bytes = std::fs::read(dir.join("S3/manifest.json")).unwrap();
        let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
        let keys =
            serde_json::from_slice(&std::fs::read(dir.join("S3/keys.json")).unwrap()).unwrap();
        let recording = manifest["recording"].as_str().unwrap();
        let file = std::fs::File::open(dir.join(recording).join("blocks.dat.zst")).unwrap();
        let raw = zstd::stream::decode_all(file).unwrap();
        let count = manifest["blocks"]["prefix_count"].as_u64().unwrap() as usize;
        let (mut blocks, mut rest) = (Vec::with_capacity(count), &raw[..]);
        while blocks.len() < count {
            let (frame, tail) = rest.split_at(8);
            assert_eq!(frame[..4], [0xfc, 0xc1, 0xb7, 0xdc], "regtest magic");
            let size = u32::from_le_bytes(frame[4..].try_into().unwrap()) as usize;
            let (block, tail) = tail.split_at(size);
            blocks.push(block.to_vec());
            rest = tail;
        }
        let prefix = &raw[..raw.len() - rest.len()];
        assert_eq!(sha256_hex(prefix), manifest["blocks"]["prefix_sha256"].as_str().unwrap());
        Evo {
            manifest_bytes,
            manifest,
            keys,
            blocks,
        }
    })
}

impl Evo {
    /// The session's options on S3 (node-l1 `session_args_for`): the cut's `session_args` but
    /// `-regtest`, then `-fastprune`, the spork key, `-dbcache=300` and `-par=1`; then `extra`.
    fn args(&self, extra: &[&str]) -> Vec<String> {
        let session = self.manifest["session_args"].as_array().unwrap();
        session
            .iter()
            .map(|a| a.as_str().unwrap())
            .filter(|a| *a != "-regtest")
            .chain(["-fastprune", SPORK_KEY, "-dbcache=300", "-par=1"])
            .chain(extra.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    fn clock(&self) -> i64 {
        self.manifest["tip"]["time"].as_i64().unwrap() + S3_CLOCK_OFFSET
    }

    fn tip(&self) -> BlockAt {
        let tip = &self.manifest["tip"];
        BlockAt(
            tip["height"].as_i64().unwrap() as i32,
            ChainHash(rpc_order(tip["hash"].as_str().unwrap())),
        )
    }

    /// The block at `height` (1 ..= the tip's).
    fn block(&self, height: i32) -> dashcore::Block {
        dashcore::consensus::deserialize(&self.blocks[height as usize - 1]).unwrap()
    }

    fn hash(&self, height: i32) -> [u8; 32] {
        self.block(height).block_hash().to_byte_array()
    }

    /// The recorded transaction `txid` (display hex) mined at `height`.
    fn tx(&self, height: i32, txid: &str) -> dashcore::Transaction {
        let want = rpc_order(txid);
        self.block(height).txdata.into_iter().find(|t| t.txid().to_byte_array() == want).unwrap()
    }

    /// keys.json's asset-lock transaction at `height`.
    fn lock_tx(&self, height: i64) -> dashcore::Transaction {
        let credit = self.keys["credit"].as_array().unwrap();
        let entry = credit.iter().find(|c| c["role"] == "lock" && c["height"] == height).unwrap();
        self.tx(height as i32, entry["txid"].as_str().unwrap())
    }

    /// The cut's image sporks, as (id, value).
    fn sporks(&self) -> Vec<(i32, i64)> {
        let ids =
            [("SPORK_19_CHAINLOCKS_ENABLED", SPORK_19), ("SPORK_2_INSTANTSEND_ENABLED", SPORK_2)];
        let sporks = self.manifest["image_sporks"].as_object().unwrap();
        sporks
            .iter()
            .map(|(name, value)| {
                let id = ids.iter().find(|(n, _)| n == name).unwrap().1;
                (id, value.as_i64().unwrap())
            })
            .collect()
    }
}

fn start(args: &[String], clock: i64, image: Option<&CoreImage>) -> ChainSession {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match oracle().chain_session(&args, clock, image).unwrap() {
        ChainStart::Started(s) => s,
        ChainStart::Refused(message) => panic!("the load was refused: {message}"),
    }
}

/// S3's image: a session at genesis on the cut's options and clock, every prefix block
/// submitted, then the image sporks (node-l1's open); and the last block's records.
fn s3_image() -> &'static (CoreImage, RawReport) {
    static IMAGE: std::sync::OnceLock<(CoreImage, RawReport)> = std::sync::OnceLock::new();
    IMAGE.get_or_init(|| {
        let evo = evo();
        let mut s = start(&evo.args(&[]), evo.clock(), None);
        let mut last = None;
        for (i, block) in evo.blocks.iter().enumerate() {
            let r = s.step(&ChainOp::Block(block.clone())).unwrap();
            assert_eq!(ok_result(&r), &Value::Null, "block {}", i + 1);
            last = Some(r);
        }
        let last = last.unwrap();
        assert_eq!(tip(&last), evo.tip());
        for (id, value) in evo.sporks() {
            assert_eq!(
                ok_result(
                    &s.step(&ChainOp::Spork {
                        id,
                        value
                    })
                    .unwrap()
                ),
                &json!(true)
            );
        }
        let SaveOutcome::Saved(image) = s.save().unwrap() else {
            panic!("the save reloads")
        };
        assert!(!image.tainted());
        (image, last.raw)
    })
}

/// A session on S3 (`instantsend`: S3is, with SPORK_2 on as its image sporks have it) with
/// `extra` options, at the cut's clock.
fn s3(extra: &[&str], instantsend: bool) -> ChainSession {
    let evo = evo();
    let mut s = start(&evo.args(extra), evo.clock(), Some(&s3_image().0));
    if instantsend {
        let r = s
            .step(&ChainOp::Spork {
                id: SPORK_2,
                value: 0,
            })
            .unwrap();
        assert_eq!(ok_result(&r), &json!(true));
    }
    s
}

/// `CompactSize` at the front of `b`, consumed.
fn read_compact(b: &mut &[u8]) -> usize {
    let (first, rest) = b.split_first().unwrap();
    let (n, width) = match first {
        0xfd => (u64::from(u16::from_le_bytes(rest[..2].try_into().unwrap())), 2),
        0xfe => (u64::from(u32::from_le_bytes(rest[..4].try_into().unwrap())), 4),
        0xff => (u64::from_le_bytes(rest[..8].try_into().unwrap()), 8),
        n => (u64::from(*n), 0),
    };
    *b = &rest[width..];
    n as usize
}

/// A special transaction's extra payload (`vExtraPayload`, after the lock time).
fn extra_payload(tx: &[u8]) -> Vec<u8> {
    let mut b = &tx[4..];
    for _ in 0..read_compact(&mut b) {
        b = &b[36..];
        let script = read_compact(&mut b);
        b = &b[script + 4..];
    }
    for _ in 0..read_compact(&mut b) {
        b = &b[8..];
        let script = read_compact(&mut b);
        b = &b[script..];
    }
    b = &b[4..];
    let len = read_compact(&mut b);
    assert_eq!(b.len(), len, "payload length");
    b.to_vec()
}

/// A CbTx payload's ChainLock (version 3 on, `evo/cbtx.h`): `(bestCLHeightDiff, bestCLSignature)`.
fn cbtx_cl(payload: &[u8]) -> (u64, String) {
    assert!(u16::from_le_bytes([payload[0], payload[1]]) >= 3, "a CbTx with its ChainLock");
    let mut b = &payload[2 + 4 + 32 + 32..];
    let diff = read_compact(&mut b) as u64;
    (diff, to_hex(&b[..96]))
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// TEMPLATE on S3 equals `getblocktemplate` on the same tip at the same clock, with an empty
/// mempool (tests/data/template-s3-v24.0.json, from release dashd v24.0.7).
#[test]
fn template_equals_getblocktemplate_at_the_same_tip() {
    let fixture: Value = serde_json::from_str(include_str!("data/template-s3-v24.0.json")).unwrap();
    let evo = evo();
    assert_eq!(fixture["args"], json!(evo.args(&[])), "the fixture's options");
    assert_eq!(fixture["mocktime"], json!(evo.clock()));
    assert_eq!(fixture["manifest_sha256"], json!(sha256_hex(&evo.manifest_bytes)));
    let mut s = s3(&[], false);
    let r = s.step(&ChainOp::Template).unwrap();
    assert_eq!(tip(&r), evo.tip(), "TEMPLATE changes no state");
    let result = ok_result(&r);
    let t = &fixture["template"];
    let bytes = hex_bytes(result["block"].as_str().expect("TEMPLATE reply's block hex"));
    let (header, block) =
        (&bytes[..80], dashcore::consensus::deserialize::<dashcore::Block>(&bytes).unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    assert_eq!(u32_at(0) as i32 as i64, t["version"].as_i64().unwrap());
    assert_eq!(
        ChainHash(header[4..36].try_into().unwrap()),
        ChainHash(rpc_order(t["previousblockhash"].as_str().unwrap()))
    );
    assert_eq!(i64::from(u32_at(68)), t["curtime"].as_i64().unwrap());
    assert_eq!(format!("{:08x}", u32_at(72)), t["bits"].as_str().unwrap());
    assert_eq!(i64::from(tip(&r).0 + 1), t["height"].as_i64().unwrap());
    let coinbase = &block.txdata[0];
    let value: u64 = coinbase.output.iter().map(|o| o.value).sum();
    assert_eq!(value, t["coinbasevalue"].as_u64().unwrap());
    let payload = hex_bytes(t["coinbase_payload"].as_str().unwrap());
    let serialized = dashcore::consensus::serialize(coinbase);
    let mut tail = Vec::new();
    compact(&mut tail, payload.len());
    tail.extend(&payload);
    assert!(serialized.ends_with(&tail), "the coinbase's CbTx payload");
    for list in ["masternode", "superblock"] {
        let want: Vec<Value> =
            t[list].as_array().unwrap().iter().map(|p| json!([p["script"], p["amount"]])).collect();
        assert_eq!(result[list], json!(want), "{list}");
        for p in &want {
            let paid = coinbase.output.iter().any(|o| {
                to_hex(o.script_pubkey.as_bytes()) == p[0].as_str().unwrap()
                    && o.value == p[1].as_u64().unwrap()
            });
            assert!(paid, "{list} payment {p} in the coinbase");
        }
    }
    let txs: Vec<String> =
        block.txdata[1..].iter().map(|t| to_hex(&dashcore::consensus::serialize(t))).collect();
    assert_eq!(json!(txs), fixture["transactions"]);
    // CreateNewBlock's own TestBlockValidity() records the proposal.
    assert!(String::from_utf8_lossy(&r.raw.records).contains("proposal"));
    // The coinbase-CL intent: no ChainLock known, so the tip's coinbase ChainLock, which the
    // template carries one block older.
    let tip_coinbase = dashcore::consensus::serialize(&evo.block(evo.tip().0).txdata[0]);
    let tip_cl = cbtx_cl(&extra_payload(&tip_coinbase));
    assert_eq!(result["cbtx_cl"], json!({"best_cl": null, "prev": [tip_cl.0, tip_cl.1]}));
    assert_eq!(cbtx_cl(&payload), (tip_cl.0 + 1, tip_cl.1.clone()));
    // With the tip's ChainLock recorded, the template carries it at distance 0.
    let tip = evo.tip();
    let sig = evo.manifest["final_state"]["chainlock"]["signature"].as_str().unwrap();
    let cl = ChainOp::ClRecord {
        height: tip.0,
        hash: tip.1.0,
        sig: hex_bytes(sig).try_into().unwrap(),
    };
    assert_eq!(ok_result(&s.step(&cl).unwrap()), &json!("accepted"));
    let r = s.step(&ChainOp::Template).unwrap();
    let result = ok_result(&r);
    let best = json!([tip.0, format!("{:?}", tip.1), sig]);
    assert_eq!(result["cbtx_cl"], json!({"best_cl": best, "prev": [tip_cl.0, tip_cl.1]}));
    let bytes = hex_bytes(result["block"].as_str().expect("TEMPLATE reply's block hex"));
    let block = dashcore::consensus::deserialize::<dashcore::Block>(&bytes).unwrap();
    let payload = extra_payload(&dashcore::consensus::serialize(&block.txdata[0]));
    assert_eq!(cbtx_cl(&payload), (0, sig.to_owned()));
}

/// `CompactSize`.
fn compact_size(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=252 => out.push(n as u8),
        253..=0xffff => {
            out.push(253);
            out.extend((n as u16).to_le_bytes());
        }
        _ => {
            out.push(254);
            out.extend((n as u32).to_le_bytes());
        }
    }
}

/// A serialized `InstantSendLock` (version 1).
fn islock(inputs: &[([u8; 32], u32)], txid: [u8; 32], cycle: [u8; 32], sig: [u8; 96]) -> Vec<u8> {
    let mut out = vec![1];
    compact_size(&mut out, inputs.len());
    for (hash, n) in inputs {
        out.extend(hash);
        out.extend(n.to_le_bytes());
    }
    out.extend(txid);
    out.extend(cycle);
    out.extend(sig);
    out
}

/// `::SerializeHash()` of a serialized lock.
fn islock_hash(lock: &[u8]) -> ChainHash {
    ChainHash(bitcoin_hashes::sha256d::Hash::hash(lock).to_byte_array())
}

fn inputs_of(tx: &dashcore::Transaction) -> Vec<([u8; 32], u32)> {
    tx.input
        .iter()
        .map(|i| (i.previous_output.txid.to_byte_array(), i.previous_output.vout))
        .collect()
}

fn txid_of(tx: &dashcore::Transaction) -> [u8; 32] {
    tx.txid().to_byte_array()
}

/// ISLOCK's reply: (class, conflicts).
fn islock_outcome(s: &mut ChainSession, lock: &[u8], tx: IsLockTx) -> (String, Value) {
    let r = s
        .step(&ChainOp::IsLock {
            lock: lock.to_vec(),
            tx,
        })
        .unwrap();
    let result = ok_result(&r);
    (
        result["class"].as_str().expect("ISLOCK reply's class").to_owned(),
        result["conflicts"].clone(),
    )
}

/// The cycle hash of a DIP0024 InstantSend lock on regtest: a block at a multiple of
/// llmq_test_dip0024's DKG interval (24).
const CYCLE: i32 = 1392;

/// ISLOCK reaches each class of NetInstantSend's checks on a crafted input (the switch off, so
/// the signature step is skipped), `known` at the AlreadyHave step, and `conflicting` names the
/// input another stored lock holds; the IS DB rows show in POST.
#[test]
fn islock_returns_each_class() {
    let evo = evo();
    let (tx605, tx606, tx607) = (evo.lock_tx(605), evo.lock_tx(606), evo.lock_tx(607));
    let cycle = evo.hash(CYCLE);
    let lock_of = |tx: &dashcore::Transaction, cycle: [u8; 32]| {
        islock(&inputs_of(tx), txid_of(tx), cycle, [0; 96])
    };
    let mined = |height: i32, tx: &dashcore::Transaction| IsLockTx::Mined {
        block: evo.hash(height),
        tx: dashcore::consensus::serialize(tx),
    };
    let lock605 = lock_of(&tx605, cycle);
    // Without -oracle-instantsend the op is refused and runs nothing.
    let mut plain = s3(&[], true);
    let refused = plain.step(&ChainOp::IsLock {
        lock: lock605.clone(),
        tx: IsLockTx::None,
    });
    assert_eq!(refused.unwrap_err().kind, ErrorKind::Argument);
    drop(plain);
    // S3: SPORK_2 off.
    let mut s = s3(&[INSTANTSEND], false);
    assert_eq!(islock_outcome(&mut s, &lock605, IsLockTx::None).0, "disabled");
    drop(s);
    let mut s = s3(&[INSTANTSEND], true);
    let class = |s: &mut ChainSession, lock: &[u8], tx| islock_outcome(s, lock, tx).0;
    // A transaction that is not the lock's is refused.
    let wrong = s.step(&ChainOp::IsLock {
        lock: lock605.clone(),
        tx: IsLockTx::Unmined(dashcore::consensus::serialize(&tx606)),
    });
    assert_eq!(wrong.unwrap_err().kind, ErrorKind::Argument);
    let max_inputs = 2_000_000 / 41;
    let many = vec![([1; 32], 0); max_inputs + 1];
    assert_eq!(
        class(&mut s, &islock(&many, txid_of(&tx605), cycle, [0; 96]), IsLockTx::None),
        "oversized"
    );
    assert_eq!(
        class(&mut s, &islock(&inputs_of(&tx605), [0; 32], cycle, [0; 96]), IsLockTx::None),
        "malformed"
    );
    assert_eq!(
        class(&mut s, &islock(&[], txid_of(&tx605), cycle, [0; 96]), IsLockTx::None),
        "malformed"
    );
    assert_eq!(class(&mut s, &lock_of(&tx605, [0xab; 32]), IsLockTx::None), "unknown-cycle");
    assert_eq!(
        class(&mut s, &lock_of(&tx605, evo.hash(CYCLE + 1)), IsLockTx::None),
        "cycle-not-base"
    );
    // Written with its mined height; the same lock again is known before any later step.
    let r = s
        .step(&ChainOp::IsLock {
            lock: lock605.clone(),
            tx: mined(605, &tx605),
        })
        .unwrap();
    assert_eq!(ok_result(&r), &json!({"class": "written", "conflicts": []}));
    let row = IsLockRow(islock_hash(&lock605), ChainHash(txid_of(&tx605)), Some(605));
    assert_eq!(r.post.is_locks, Some(vec![row]));
    assert_eq!(class(&mut s, &lock605, mined(605, &tx605)), "known");
    // Another lock of the same transaction.
    assert_eq!(
        class(&mut s, &lock_of(&tx605, evo.hash(CYCLE - 24)), mined(605, &tx605)),
        "same-txid"
    );
    // A lock of another txid on one of 605's inputs: PreVerifyIsLock() refuses it with the
    // conflict reported, and the lock is dropped (so conflicting again after).
    let first = inputs_of(&tx605)[0];
    let other = islock(&[first], [0x55; 32], cycle, [0; 96]);
    let (cls, conflicts) = islock_outcome(&mut s, &other, IsLockTx::None);
    assert_eq!(cls, "conflicting");
    let conflict = json!([[
        format!("{:?}", ChainHash(first.0)),
        first.1,
        format!("{:?}", islock_hash(&lock605))
    ]]);
    assert_eq!(conflicts, conflict);
    assert_eq!(islock_outcome(&mut s, &other, IsLockTx::None), ("conflicting".into(), conflict));
    // The transaction's inputs are not the lock's.
    let skewed = islock(&[([0x66; 32], 0)], txid_of(&tx607), cycle, [0; 96]);
    let tx = IsLockTx::Unmined(dashcore::consensus::serialize(&tx607));
    assert_eq!(class(&mut s, &skewed, tx), "inputs-mismatch");
    // No transaction: pending, and absent from the IS DB's locks.
    let lock607 = lock_of(&tx607, cycle);
    let r = s
        .step(&ChainOp::IsLock {
            lock: lock607.clone(),
            tx: IsLockTx::None,
        })
        .unwrap();
    assert_eq!(ok_result(&r)["class"], "pending");
    assert_eq!(r.post.is_locks.as_ref().expect("POST is_locks").len(), 1);
    // An unmined transaction is written without a height.
    let pool_txid = evo.keys["pool"][0]["txid"].as_str().unwrap();
    let pool = evo.tx(evo.keys["pool"][0]["height"].as_i64().unwrap() as i32, pool_txid);
    let lock_pool = lock_of(&pool, cycle);
    let r = s
        .step(&ChainOp::IsLock {
            lock: lock_pool.clone(),
            tx: IsLockTx::Unmined(dashcore::consensus::serialize(&pool)),
        })
        .unwrap();
    assert_eq!(ok_result(&r)["class"], "written");
    let rows = r.post.is_locks.expect("POST is_locks");
    assert!(
        rows.contains(&IsLockRow(islock_hash(&lock_pool), ChainHash(txid_of(&pool)), None)),
        "{rows:?}"
    );
    // Mined in a ChainLocked block: dropped.
    let tip = evo.tip();
    let cl = ChainOp::ClRecord {
        height: tip.0,
        hash: tip.1.0,
        sig: [0; 96],
    };
    assert_eq!(ok_result(&s.step(&cl).unwrap()), &json!("accepted"));
    assert_eq!(class(&mut s, &lock_of(&tx606, cycle), mined(606, &tx606)), "cl-dropped");
}

/// A lock some of whose inputs stored locks have: `conflicting` lists exactly those inputs, in
/// the lock's input order, each with the stored lock that has it (an input no lock has is not
/// listed).
#[test]
fn islock_conflicts_list_each_input_in_order() {
    let evo = evo();
    let (tx605, tx606) = (evo.lock_tx(605), evo.lock_tx(606));
    let cycle = evo.hash(CYCLE);
    let mut s = s3(&[INSTANTSEND], true);
    let mut write = |tx: &dashcore::Transaction, height: i32| {
        let lock = islock(&inputs_of(tx), txid_of(tx), cycle, [0; 96]);
        let mined = IsLockTx::Mined {
            block: evo.hash(height),
            tx: dashcore::consensus::serialize(tx),
        };
        assert_eq!(islock_outcome(&mut s, &lock, mined).0, "written", "{height}");
        islock_hash(&lock)
    };
    let (stored605, stored606) = (write(&tx605, 605), write(&tx606, 606));
    let first606 = inputs_of(&tx606)[0];
    let mut inputs = vec![first606, ([0x77; 32], 0)];
    inputs.extend(inputs_of(&tx605));
    let row = |(hash, n): ([u8; 32], u32), lock: ChainHash| {
        json!([format!("{:?}", ChainHash(hash)), n, format!("{:?}", lock)])
    };
    let mut rows = vec![row(first606, stored606)];
    rows.extend(inputs_of(&tx605).into_iter().map(|input| row(input, stored605)));
    let probe = islock(&inputs, [0x55; 32], cycle, [0; 96]);
    assert_eq!(
        islock_outcome(&mut s, &probe, IsLockTx::None),
        ("conflicting".into(), Value::Array(rows))
    );
}

/// With -oracle-real-sigs, ISLOCK's signature step runs: an undecodable signature and a
/// well-formed one that is not the quorum's are bad-sig; the steps before it are unchanged.
#[test]
fn islock_checks_signatures_with_the_switch() {
    let evo = evo();
    let tx605 = evo.lock_tx(605);
    let cycle = evo.hash(CYCLE);
    let mut s = s3(&[INSTANTSEND, REAL_SIGS], true);
    let tx = || IsLockTx::Mined {
        block: evo.hash(605),
        tx: dashcore::consensus::serialize(&tx605),
    };
    let zero = islock(&inputs_of(&tx605), txid_of(&tx605), cycle, [0; 96]);
    assert_eq!(islock_outcome(&mut s, &zero, tx()).0, "bad-sig");
    let recorded =
        hex_bytes(evo.manifest["final_state"]["chainlock"]["signature"].as_str().unwrap());
    let other = islock(&inputs_of(&tx605), txid_of(&tx605), cycle, recorded.try_into().unwrap());
    assert_eq!(islock_outcome(&mut s, &other, tx()).0, "bad-sig");
    let unknown = islock(&inputs_of(&tx605), txid_of(&tx605), [0xab; 32], [0; 96]);
    assert_eq!(islock_outcome(&mut s, &unknown, tx()).0, "unknown-cycle");
    let r = s.step(&ChainOp::Activate).unwrap();
    assert_eq!(r.post.is_locks, Some(vec![]), "nothing was written");
}

/// The real-signature switch: on S3 with it, a stub ChainLock signature is refused and the
/// recorded one (the cut's ChainLock on its tip) accepted; on S0 without it, a stub is accepted.
#[test]
fn the_real_sig_switch_rejects_a_stub_sig() {
    let evo = evo();
    let tip = evo.tip();
    let cl = |sig: [u8; 96]| ChainOp::ClRecord {
        height: tip.0,
        hash: tip.1.0,
        sig,
    };
    let mut s = s3(&[REAL_SIGS], false);
    let r = s.step(&cl([0; 96])).unwrap();
    assert_eq!(ok_result(&r), &json!("invalid-sig"));
    assert_eq!(r.post.best_cl, Some(None));
    let recorded =
        hex_bytes(evo.manifest["final_state"]["chainlock"]["signature"].as_str().unwrap());
    let r = s.step(&cl(recorded.try_into().unwrap())).unwrap();
    assert_eq!(ok_result(&r), &json!("accepted"));
    assert_eq!(r.post.best_cl, Some(Some(tip)));
    drop(s);
    // Without the switch S3 takes the stub, as S0 does.
    let mut s = s3(&[], false);
    assert_eq!(ok_result(&s.step(&cl([0; 96])).unwrap()), &json!("accepted"));
    drop(s);
    let w = world();
    let mut s = session(None);
    connect_prefix(&mut s, &w);
    let top = &w.prefix[PREFIX as usize - 1];
    let stub = ChainOp::ClRecord {
        height: top.height,
        hash: top.hash,
        sig: [0; 96],
    };
    assert_eq!(ok_result(&s.step(&stub).unwrap()), &json!("accepted"));
}

/// The last non-null `mnl` of a report's records (O8's C record).
fn records_mnl(records: &[u8]) -> Option<String> {
    fn find(v: &Value) -> Option<String> {
        match v {
            Value::Object(m) => m
                .get("mnl")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| m.values().find_map(find)),
            Value::Array(a) => a.iter().find_map(find),
            _ => None,
        }
    }
    records
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| find(&serde_json::from_slice(l).unwrap()))
        .next_back()
}

/// The raw JSON of each ABI 37 POST field, in key order.
fn abi_37_fields(post: &[u8]) -> String {
    let all: serde_json::Map<String, Value> = serde_json::from_slice(post).unwrap();
    let kept = without_keys(post, &[]);
    assert_eq!(kept, post);
    ABI_37_EVO_POST.iter().map(|k| format!("{k}={}", all[*k])).collect::<Vec<_>>().join(" ")
}

/// The POST fields on S3's recorded tip: each against an independent record of the cut (the
/// tip block's own C record for mnl, the manifest's credit pool and EHF signal, the recording's
/// asset-unlock indexes), then all five as a known-answer hash.
#[test]
fn the_post_fields_answer_known_values_on_a_recorded_block() {
    let evo = evo();
    let mut s = s3(&[], false);
    let r = s.step(&ChainOp::Activate).unwrap();
    let post = &r.post;
    let mnl = records_mnl(&s3_image().1.records).expect("the tip block's C record has an mnl");
    assert_eq!(format!("{:?}", post.mnl.expect("POST mnl").expect("POST mnl not null")), mnl);
    let duffs = |v: &Value| (v.as_f64().unwrap() * 1e8).round() as i64;
    let pool = &evo.manifest["final_state"]["credit_pool"];
    let unlocks = std::fs::read(evo_dir().join("rec-1/recording.json")).unwrap();
    let unlocks: Value = serde_json::from_slice(&unlocks).unwrap();
    let indexes: Vec<u64> = unlocks["unlocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["index"].as_u64().unwrap())
        .collect();
    assert_eq!(indexes, (1..=7).collect::<Vec<_>>(), "the recording's unlock indexes");
    let want = TipCreditPool {
        balance: duffs(&pool["balance"]),
        indexes: vec![(1, 8)],
        limit: duffs(&pool["currentlimit"]),
        unlocked: duffs(&pool["window"]["unlocked"]),
    };
    assert_eq!(post.credit_pool.as_ref(), Some(&want));
    let signal = &evo.manifest["final_state"]["mnhf_signals"]["650"][0];
    let ehf = (signal["bit"].as_u64().unwrap() as u8, signal["height"].as_i64().unwrap() as i32);
    assert_eq!(post.ehf, Some(vec![ehf]));
    assert_eq!((post.mn_meta.as_deref(), post.is_locks.as_deref()), (Some(&[][..]), Some(&[][..])));
    let fields = abi_37_fields(&r.raw.post);
    assert_eq!(sha256_hex(fields.as_bytes()), S3_POST_KAT, "{fields}");
}

/// sha256 of [`abi_37_fields`] at S3's tip.
const S3_POST_KAT: &str = "e5638ade8ef47b2bcf0f08783f9a31874a2a5610d9513415e876779fcedafe31";

/// D35: CheckCbTxBestChainlock()'s cache is emptied at every load: after a CLEAN restart, the
/// next template and the verdict on it, with their POST best_cl, are a fresh session's.
#[test]
fn a_clean_restart_drops_the_cbtx_chainlock_cache() {
    let evo = evo();
    let tip = evo.tip();
    let cl = ChainOp::ClRecord {
        height: tip.0,
        hash: tip.1.0,
        sig: [0; 96],
    };
    let probe = |s: &mut ChainSession| -> Vec<RawReport> {
        let template = s.step(&ChainOp::Template).unwrap();
        // CreateNewBlock leaves the merkle root to its caller.
        let bytes =
            hex_bytes(ok_result(&template)["block"].as_str().expect("TEMPLATE reply's block hex"));
        let mut block: dashcore::Block = dashcore::consensus::deserialize(&bytes).unwrap();
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        let verdict = s.step(&ChainOp::Proposal(dashcore::consensus::serialize(&block))).unwrap();
        assert_eq!(ok_result(&verdict), &Value::Null, "the template is valid");
        vec![template.raw.normalized(), verdict.raw.normalized()]
    };
    let mut s = s3(&[], false);
    assert_eq!(ok_result(&s.step(&cl).unwrap()), &json!("accepted"));
    let before = probe(&mut s);
    let restarted = s.step(&ChainOp::Restart(RestartKind::Clean)).unwrap();
    assert_eq!(restarted.post.best_cl, Some(None), "Core keeps no ChainLock across a restart");
    let after = probe(&mut s);
    drop(s);
    let mut fresh = s3(&[], false);
    let want = probe(&mut fresh);
    assert_ne!(
        before[0].reply, want[0].reply,
        "the recorded ChainLock went into the first template"
    );
    for (i, (a, b)) in after.iter().zip(&want).enumerate() {
        assert_eq!(
            a,
            b,
            "probe {i}: {} vs {}",
            String::from_utf8_lossy(&a.reply),
            String::from_utf8_lossy(&b.reply)
        );
        assert_eq!(ChainReport::decode(a.clone()).post.best_cl, Some(None));
    }
}

/// The template's block made submittable: its merkle root set and a nonce ground to regtest's
/// bits (CreateNewBlock leaves both to its caller).
fn mined_template(template: &ChainReport) -> Vec<u8> {
    let bytes =
        hex_bytes(ok_result(template)["block"].as_str().expect("TEMPLATE reply's block hex"));
    let mut block: dashcore::Block = dashcore::consensus::deserialize(&bytes).unwrap();
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while {
        let hash = block.block_hash().to_byte_array();
        let big_endian: Vec<u8> = hash.iter().rev().copied().collect();
        big_endian.as_slice() > [0x7f, 0xff, 0xff].as_slice()
    } {
        block.header.nonce += 1;
    }
    dashcore::consensus::serialize(&block)
}

/// The IS listener keeps the IS DB as NetInstantSend does: with ChainLocks off, a new tip removes
/// the locks mined nInstantSendKeepLock (6) blocks below it (UpdatedBlockTip).
#[test]
fn the_is_listener_removes_kept_locks_without_chainlocks() {
    let evo = evo();
    let tx605 = evo.lock_tx(605);
    let lock = islock(&inputs_of(&tx605), txid_of(&tx605), evo.hash(CYCLE), [0; 96]);
    let mut s = s3(&[INSTANTSEND], true);
    let mined = IsLockTx::Mined {
        block: evo.hash(605),
        tx: dashcore::consensus::serialize(&tx605),
    };
    assert_eq!(islock_outcome(&mut s, &lock, mined).0, "written");
    let off = ChainOp::Spork {
        id: SPORK_19,
        value: SPORK_OFF,
    };
    assert_eq!(ok_result(&s.step(&off).unwrap()), &json!(true));
    let template = s.step(&ChainOp::Template).unwrap();
    let r = s.step(&ChainOp::Block(mined_template(&template))).unwrap();
    assert_eq!(ok_result(&r), &Value::Null);
    assert_eq!(tip(&r).0, evo.tip().0 + 1);
    assert_eq!(r.post.is_locks, Some(vec![]), "the lock mined at 605 is fully confirmed");
}
