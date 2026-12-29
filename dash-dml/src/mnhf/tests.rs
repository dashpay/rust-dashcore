//! The MNHF manager's rules on crafted blocks (EV3-3): the activation check, signal extraction,
//! the cache's LRU, rows and the cache entry before V20, and the undo. Core's answers are
//! `tests/mnhf_step_vectors.rs` and node-l1's `diff_mnhf_step`.

use std::sync::Arc;

use dash_consensus::TxRef;
use dash_num::{Arith256, CompactTarget};
use dash_params::{Bip9Deployment, ChainParamsBuilder, DeploymentPos, Network, Release};
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut};
use dash_types::Numeric as _;

use super::*;
use crate::store::{EvoDelta, MemEvoStore};

/// Regtest's bits (chainparams.cpp:842-867): testdummy is not an EHF deployment, v24 is.
const TESTDUMMY: u8 = 28;
const V24: u8 = 13;
const T: i64 = 1_700_000_000;

fn params(v20_height: u32) -> ChainSetup {
    let mut p =
        ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest params");
    p.consensus.v20_height = v20_height.into();
    p
}

fn tx(version: i16, tx_type: u16, payload: Vec<u8>) -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        version,
        TxType::new(tx_type),
        vec![TxIn::new(OutPoint::new(TxHash::from([7; 32]), 0), Default::default(), u32::MAX)],
        vec![TxOut::from_duffs(0, vec![0x51].into())],
        0,
        payload,
    )))
}

/// An `MNHFTxPayload` (version 1, `bit`, a null quorum hash and signature), then `trailing`.
fn signal_payload(bit: u8, trailing: usize) -> Vec<u8> {
    let mut p = vec![1, bit];
    p.extend([0; 32 + 96]);
    p.extend(vec![0; trailing]);
    p
}

fn signal(bit: u8) -> TxRef {
    tx(3, 7, signal_payload(bit, 0))
}

fn block(signals: &[u8]) -> Block {
    let genesis = dash_consensus::params::genesis_block(&params(0));
    let mut txs = vec![tx(1, 0, vec![])];
    txs.extend(signals.iter().map(|&b| signal(b)));
    Block::new(dash_consensus::Header::new(genesis.header()), txs)
}

/// A line of blocks from genesis, block `h` with hash `[h, 0xe0]` and median time past `T + h`.
struct Line(Vec<HeaderCtx>);

impl Line {
    fn new(tip: u32) -> Self {
        Self(
            (0..=tip)
                .map(|height| {
                    let mut hash = [0u8; 32];
                    hash[..4].copy_from_slice(&height.to_le_bytes());
                    hash[31] = 0xe0;
                    HeaderCtx {
                        height,
                        hash: BlockHash::from(hash),
                        time: 0,
                        bits: CompactTarget::new(0x207f_ffff),
                        version: 4,
                        mtp: T + i64::from(height),
                        chain_work: Arith256::ZERO,
                    }
                })
                .collect(),
        )
    }

    fn hash(&self, h: u32) -> BlockHash {
        self.0[h as usize].hash
    }
}

impl ChainAncestry for Line {
    fn header(&self, id: BlockId) -> HeaderCtx {
        self.0[id.0 as usize]
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        (height <= id.0).then_some(BlockId(height))
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        id.0.checked_sub(1).map(BlockId)
    }
}

/// Block `h`, with median time past [`T`].
fn at(h: u32) -> HeaderCtx {
    HeaderCtx {
        mtp: T,
        ..Line::new(h).header(BlockId(h))
    }
}

fn row(line: &Line, h: u32, signals: Option<EhfSignals>) -> EvoDelta {
    EvoDelta {
        block: line.hash(h),
        height: h,
        dml: None,
        mined_commitments: Vec::new(),
        credit_data: None,
        credit_pool: None,
        mnhf_signals: signals,
        erased_mined: Vec::new(),
        evo_tip: None,
    }
}

fn signals(pairs: &[(u8, i32)]) -> EhfSignals {
    pairs.iter().copied().collect()
}

fn reason<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, MnhfError<E>>) -> String {
    r.expect_err("a reject").reject_reason().expect("a verdict").to_owned()
}

// Core: chainparams.cpp:109-130
#[test]
fn activation_by_window_and_use_ehf() {
    let mut p = params(0);
    let window = |p: &mut ChainSetup, pos, bit: i32, start: i64, timeout: i64, ehf: bool| {
        let d: &mut Bip9Deployment = p.consensus.deployments.deployment_mut(pos).expect("v24");
        (d.bit, d.start_time, d.timeout, d.use_ehf) = (bit, start, timeout, ehf);
    };
    // An unknown bit, and any bit outside every window on it, is valid (quirk 31).
    assert!(is_valid_mn_activation(&p, 5, T));
    window(&mut p, DeploymentPos::TestDummy, 9, T, T + 10, false);
    window(&mut p, DeploymentPos::V24, 9, T + 5, T + 20, true);
    window(&mut p, DeploymentPos::EvoShares, 9, T + 30, T + 40, false);
    // The first deployment whose window holds the time decides; bounds are inclusive.
    assert!(!is_valid_mn_activation(&p, 9, T));
    assert!(!is_valid_mn_activation(&p, 9, T + 10));
    assert!(is_valid_mn_activation(&p, 9, T + 11));
    assert!(is_valid_mn_activation(&p, 9, T + 20));
    assert!(is_valid_mn_activation(&p, 9, T + 25));
    assert!(!is_valid_mn_activation(&p, 9, T + 30));
    assert!(is_valid_mn_activation(&p, 9, T - 1));
}

/// `IsValidMNActivation` is false for a bit at or past `VERSIONBITS_NUM_BITS`. Core's `-1` has no
/// `u8` form.
// Core: chainparams.cpp:111; test/evo_mnhf_tests.cpp:74-76 (dashpay/dash#8098)
#[test]
fn out_of_range_bits_are_not_valid_mn_activations() {
    let p = params(0);
    for bit in [NUM_BITS, 32, u8::MAX] {
        for time in [0, T, i64::MAX] {
            assert!(!is_valid_mn_activation(&p, bit, time), "bit {bit} at {time}");
        }
    }
}

// Core: chainparams.cpp:109-130 (v24.0.7)
#[test]
fn an_activation_check_logs_cores_lines() {
    let mut p = params(0);
    let mut window = |pos, bit: i32, start: i64, timeout: i64, ehf: bool| {
        let d: &mut Bip9Deployment = p.consensus.deployments.deployment_mut(pos).expect("v24");
        (d.bit, d.start_time, d.timeout, d.use_ehf) = (bit, start, timeout, ehf);
    };
    window(DeploymentPos::TestDummy, 9, 10, 20, false);
    window(DeploymentPos::V24, 9, 15, 30, true);
    window(DeploymentPos::EvoShares, 9, 40, 50, false);
    let lines = |bit, time| {
        let mut lines = Vec::new();
        mn_activation(&p, bit, time, &mut |line| lines.push(line.to_string()));
        lines
    };
    let late = |name, start, timeout| {
        format!(
            "IsValidMNActivation: activation by bit=9 deployment='{name}' is out of time range \
             start={start} timeout={timeout}"
        )
    };
    assert_eq!(
        lines(9, 25),
        [late("testdummy", 10, 20), "IsValidMNActivation: set MnEHF for bit=9 is valid".into()]
    );
    assert_eq!(
        lines(9, 10),
        ["IsValidMNActivation: trying to set MnEHF for non-masternode activation fork bit=9"]
    );
    assert_eq!(
        lines(9, 60),
        [
            late("testdummy", 10, 20),
            late("v24", 15, 30),
            late("evo_shares", 40, 50),
            "IsValidMNActivation: WARNING: unknown MnEHF fork bit=9".into(),
        ]
    );
    assert!(lines(NUM_BITS, 25).is_empty());
}

/// `CheckMNHFTx` asks `IsValidMNActivation` only for a payload that passes `IsTriviallyValid`.
// Core: evo/mnhftx.cpp:110-126 (v24.0.7)
#[test]
fn a_checked_signal_logs_its_activation() {
    let p = params(0);
    let lines = |tx: &Tx| {
        let mut lines = Vec::new();
        trace_activation_check(&p, tx, tx.payload(), T, &mut |line| lines.push(line));
        lines
    };
    let valid = MnhfLine::ActivationValid {
        bit: V24,
    };
    assert_eq!(lines(&signal(V24)), [valid]);
    assert!(lines(&signal(NUM_BITS)).is_empty());
    assert!(lines(&tx(2, 7, signal_payload(V24, 0))).is_empty());
    assert!(lines(&tx(3, 7, signal_payload(V24, 1))).is_empty());
    for version in [0, 2] {
        let mut payload = signal_payload(V24, 0);
        payload[0] = version;
        assert!(lines(&tx(3, 7, payload)).is_empty(), "version {version}");
    }
}

// Core: evo/mnhftx.cpp:210-285 (v24.0.7)
#[test]
fn a_block_and_its_undo_log_cores_lines() {
    let (p, line, store, manager) =
        (params(0), Line::new(12), MemEvoStore::new(), MnhfManager::new());
    let store = store.view(&line);
    let view = MnhfView {
        manager: &manager,
        params: &p,
        chain: &line,
        store: &store,
    };
    view.seed_cache(BlockId(9), EhfSignals::new());
    let mut lines = Vec::new();
    let mut log = |line: MnhfLine| lines.push((line.is_debug(), line.to_string()));
    view.process_block_traced(&block(&[]), BlockId(10), false, &mut log).unwrap();
    view.process_block_traced(&block(&[V24, 5]), BlockId(11), false, &mut log).unwrap();
    assert_eq!(view.undo_block_traced(&block(&[V24]), BlockId(11), &mut log), Ok(true));
    assert_eq!(view.undo_block_traced(&block(&[]), BlockId(11), &mut log), Ok(true));
    assert_eq!(view.undo_block_traced(&block(&[5, 5]), BlockId(11), &mut log), Ok(false));
    let hash = line.hash(11);
    let known = "number of known signals:";
    let want = [
        (true, "CMNHFManager::ProcessBlock: no new signals; number of known signals: 0".into()),
        (false, format!("CMNHFManager::ProcessBlock: add mnhf bit=13 block:{hash} {known}0")),
        (false, "IsValidMNActivation: set MnEHF for bit=13 is valid".into()),
        (false, format!("CMNHFManager::ProcessBlock: add mnhf bit=5 block:{hash} {known}0")),
        (false, "IsValidMNActivation: WARNING: unknown MnEHF fork bit=5".into()),
        (false, format!("UndoBlock: exclude mnhf bit=13 block:{hash} {known}2")),
        (false, "CMNHFManager::UndoBlock: failed to extract signals".into()),
    ];
    assert_eq!(lines, want);
}

// Core: evo/mnhftx.cpp:176-208
#[test]
fn signals_extract_after_the_coinbase() {
    assert_eq!(extract_signals(&block(&[V24, 5])), Ok(vec![V24, 5]));
    let mut b = block(&[V24]).txs().to_vec();
    // The coinbase is skipped even as a signal; a non-special version, another type and a
    // payload with a trailing byte carry no signal.
    b[0] = signal(14);
    b.push(tx(2, 7, signal_payload(15, 0)));
    b.push(tx(3, 8, signal_payload(16, 0)));
    b.push(tx(3, 7, signal_payload(17, 1)));
    let b = Block::new(*block(&[]).header(), b);
    assert_eq!(extract_signals(&b), Ok(vec![V24]));
    let err = extract_signals(&block(&[V24, 5, V24])).unwrap_err();
    assert_eq!(err.reject_reason(), "bad-mnhf-duplicates-in-block");
}

// Core: evo/mnhftx.cpp:210-251
#[test]
fn checks_run_per_bit_in_order() {
    let p = params(0);
    let run = |bits: &[u8], stage: &[(u8, i32)], just_check: bool| {
        let stage = || Ok::<_, StoreError>(signals(stage));
        process_signals(&block(bits), &at(40), &p, just_check, stage, &mut |_| {})
    };
    assert_eq!(run(&[V24, 5], &[], false), Ok(signals(&[(5, 40), (V24, 40)])));
    assert_eq!(reason(run(&[V24], &[(V24, 30)], false)), "bad-mnhf-duplicate");
    assert_eq!(reason(run(&[TESTDUMMY, V24], &[(V24, 30)], false)), "bad-mnhf-non-mn-fork");
    assert_eq!(reason(run(&[V24, TESTDUMMY], &[(V24, 30)], false)), "bad-mnhf-duplicate");
    // The duplicate in the block comes before the stage is read.
    let read = std::cell::Cell::new(false);
    let stage = || {
        read.set(true);
        Ok::<_, StoreError>(EhfSignals::new())
    };
    let r = process_signals(&block(&[V24, V24]), &at(40), &p, false, stage, &mut |_| {});
    assert_eq!((reason(r), read.get()), ("bad-mnhf-duplicates-in-block".to_owned(), false));
    // A bit CheckMNHFTx refuses: its reason, before the block's duplicates and the stage.
    assert_eq!(reason(run(&[V24, V24, 29], &[], false)), "bad-mnhf-nbit-out-of-bounds");
    assert_eq!(reason(run(&[u8::MAX], &[], true)), "bad-mnhf-nbit-out-of-bounds");
    // A bit out of range in transactions that carry no signal is not checked: a payload with a
    // trailing byte, a non-special version, another type.
    let mut b = block(&[V24]).txs().to_vec();
    b.push(tx(3, 7, signal_payload(30, 1)));
    b.push(tx(2, 7, signal_payload(30, 0)));
    b.push(tx(3, 8, signal_payload(30, 0)));
    let b = Block::new(*block(&[]).header(), b);
    let stage = || Ok::<_, StoreError>(EhfSignals::new());
    let r = process_signals(&b, &at(40), &p, false, stage, &mut |_| {});
    assert_eq!(r, Ok(signals(&[(V24, 40)])));
    // A stage the store cannot read is its fault, not a verdict.
    let fault = StoreError::inconsistent("a fault");
    let stage = || Err(fault.clone());
    let r = process_signals(&block(&[5]), &at(40), &p, false, stage, &mut |_| {});
    assert_eq!(r, Err(MnhfError::Store(fault)));
    // With fJustCheck, the stage alone.
    assert_eq!(run(&[5], &[(V24, 30)], true), Ok(signals(&[(V24, 30)])));
}

// Core: unordered_lru_cache.h:39-117
#[test]
fn the_cache_keeps_the_most_recent_thousand() {
    let key = |i: u32| {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&i.to_le_bytes());
        BlockHash::from(h)
    };
    let mut cache = SignalsCache::default();
    for i in 0..2000 {
        cache.insert(key(i), signals(&[(1, i as i32)]));
    }
    assert_eq!(cache.map.len(), 2000);
    // A hit restamps; a miss does not count.
    assert_eq!(cache.get(&key(0)), Some(signals(&[(1, 0)])));
    assert_eq!(cache.get(&key(5000)), None);
    cache.insert(key(2000), EhfSignals::new());
    assert_eq!(cache.map.len(), CACHE_SIZE);
    assert!(cache.map.contains_key(&key(0)) && cache.map.contains_key(&key(2000)));
    assert!(cache.map.contains_key(&key(1002)) && !cache.map.contains_key(&key(1001)));
    assert_eq!(cache.access_counter, 2002);
}

// Core: evo/mnhftx.cpp:210-262, :323-383 (O2a-MNHF D13, D16)
#[test]
fn rows_from_v20_and_the_cache_entry_below_it() {
    let line = Line::new(12);
    let p = params(10);
    let store = MemEvoStore::new();
    let evo = store.view(&line);
    let view_of = |manager| MnhfView {
        manager,
        params: &p,
        chain: &line,
        store: &evo,
    };
    let manager = MnhfManager::new();
    let view = view_of(&manager);
    // Below V20 the stage is empty and nothing is stored; the signals stay in the cache.
    let at9 = view.process_block(&block(&[V24]), BlockId(9), false).unwrap();
    assert_eq!((at9.signals, at9.row), (signals(&[(V24, 9)]), None));
    // The first V20 block reads them from the cache (DeploymentActiveAfter(9, V20)).
    assert_eq!(view.signals_stage(Some(BlockId(9))).unwrap(), signals(&[(V24, 9)]));
    let at10 = view.process_block(&block(&[5]), BlockId(10), false).unwrap();
    assert_eq!(at10.row, Some(signals(&[(5, 10), (V24, 9)])));
    // A fresh manager (a restart) has no entry for block 9: Core reads the empty map.
    let restarted = MnhfManager::new();
    assert_eq!(view_of(&restarted).signals_stage(Some(BlockId(9))).unwrap(), EhfSignals::new());
    // Just checking caches only what reading the stage cached (block 9's empty map) and
    // stores no row.
    let fresh = MnhfManager::new();
    let checked = view_of(&fresh).process_block(&block(&[V24]), BlockId(10), true).unwrap();
    assert_eq!(
        (checked, fresh.cached()),
        (
            MnhfProcessed {
                signals: EhfSignals::new(),
                row: None,
            },
            1
        )
    );
}

/// D15, D17: rows come from the store; a missing one is a fault; the undo checks the row.
#[test]
fn rows_from_the_store_and_the_undo() {
    let line = Line::new(12);
    let p = params(10);
    let mut store = MemEvoStore::new();
    store.apply(&row(&line, 10, Some(signals(&[(V24, 10)])))).unwrap();
    store.apply(&row(&line, 11, Some(signals(&[(V24, 10), (5, 11)])))).unwrap();
    let evo = store.view(&line);
    let manager = MnhfManager::new();
    let view = MnhfView {
        manager: &manager,
        params: &p,
        chain: &line,
        store: &evo,
    };
    assert_eq!(view.signals_stage(Some(BlockId(11))).unwrap(), signals(&[(5, 11), (V24, 10)]));
    assert_eq!(reason(view.process_block(&block(&[5]), BlockId(12), false)), "bad-mnhf-duplicate");
    assert_eq!(view.get_for_block(BlockId(12)), Err(GetForBlockError::Missing(line.hash(12))));

    assert_eq!(view.undo_block(&block(&[5]), BlockId(11)), Ok(true));
    assert_eq!(view.undo_block(&block(&[]), BlockId(12)), Ok(true));
    assert_eq!(view.undo_block(&block(&[5, 5]), BlockId(11)), Ok(false));
    assert_eq!(
        view.undo_block(&block(&[5]), BlockId(12)),
        Err(GetForBlockError::Missing(line.hash(12)))
    );
    assert!(matches!(
        view.undo_block(&block(&[14]), BlockId(11)),
        Err(GetForBlockError::Store(StoreError::Inconsistent { .. }))
    ));
}

/// A block with no stored signals: `GetForBlock` throws `EvoDbMissingStateError` with Core's text
/// and never rebuilds them, from `process_block`'s stage read and versionbits' source alike, and
/// no verdict comes of it (D21); once the block is connected, its row answers.
// Core: evo/mnhftx.cpp:286-290; test/evo_mnhf_tests.cpp:162-189 (dashpay/dash#8098)
#[test]
fn signals_unavailable_for_unconnected_block() {
    let line = Line::new(13);
    let p = params(10);
    let mut store = MemEvoStore::new();
    store.apply(&row(&line, 11, Some(signals(&[(V24, 11)])))).unwrap();
    let manager = MnhfManager::new();
    let missing = GetForBlockError::Missing(line.hash(12));
    {
        let evo = store.view(&line);
        let view = MnhfView {
            manager: &manager,
            params: &p,
            chain: &line,
            store: &evo,
        };
        assert_eq!(view.signals_stage(Some(BlockId(11))), Ok(signals(&[(V24, 11)])));
        assert_eq!(view.signals_stage(Some(BlockId(12))), Err(missing.clone()));
        assert_eq!(
            missing.to_string(),
            format!("MNHF signals unavailable for block {}", line.hash(12))
        );
        for just_check in [false, true] {
            let r = view.process_block(&block(&[5]), BlockId(13), just_check);
            assert_eq!(r, Err(MnhfError::Store(missing.clone())));
            assert_eq!(r.unwrap_err().reject_reason(), None);
        }
        let read = view.signals_for_block(BlockId(12)).expect_err("no signals for block 12");
        assert_eq!(read.downcast_ref(), Some(&missing), "{read}");
        assert_eq!(read.to_string(), missing.to_string());
    }
    // Connecting block 12 stores its row.
    store.apply(&row(&line, 12, Some(signals(&[(V24, 11)])))).unwrap();
    let evo = store.view(&line);
    let view = MnhfView {
        manager: &manager,
        params: &p,
        chain: &line,
        store: &evo,
    };
    assert_eq!(view.signals_stage(Some(BlockId(12))), Ok(signals(&[(V24, 11)])));
}

/// The genesis block is never connected, so nothing is stored for it, and it has no signals even
/// with V20 active from height 0.
// Core: evo/mnhftx.cpp:336-337; test/evo_mnhf_tests.cpp:145-160 (dashpay/dash#8098)
#[test]
fn genesis_has_no_signals_when_v20_is_active_from_genesis() {
    let line = Line::new(2);
    let p = params(0);
    let store = MemEvoStore::new();
    let evo = store.view(&line);
    let manager = MnhfManager::new();
    let view = MnhfView {
        manager: &manager,
        params: &p,
        chain: &line,
        store: &evo,
    };
    assert_eq!(view.get_for_block(BlockId(0)), Ok(EhfSignals::new()));
    assert_eq!(view.signals_stage(Some(BlockId(0))), Ok(EhfSignals::new()));
    assert_eq!(
        view.signals_for_block(BlockId(0)).map_err(|e| e.to_string()),
        Ok(EhfSignals::new())
    );
    assert_eq!(view.get_for_block(BlockId(1)), Err(GetForBlockError::Missing(line.hash(1))));
}

/// Quirk 31's bit parts on the real networks: a bit no deployment uses (the historic 10, 11, 12
/// signals) is valid at any time and never expires from the stage, so a re-signal stays a
/// duplicate. The signer and request-id parts are `CheckMNHFTx` (EV1).
// Core: chainparams.cpp:109-130, evo/mnhftx.cpp:61-92
#[test]
fn unknown_and_historic_bits_on_mainnet_and_testnet() {
    for network in [Network::Main, Network::Testnet3] {
        let mut p = ChainParamsBuilder::new(network, Release::V24_0).build().expect("params");
        for bit in [5, 10, 11, 12] {
            for time in [0, T, i64::MAX] {
                assert!(is_valid_mn_activation(&p, bit, time), "{network:?} bit {bit}");
            }
        }
        p.consensus.v20_height = 10u32.into();
        let line = Line::new(12);
        let mut store = MemEvoStore::new();
        let historic = signals(&[(10, 1), (11, 2), (12, 3)]);
        store.apply(&row(&line, 10, Some(historic))).unwrap();
        store.apply(&row(&line, 11, Some(historic))).unwrap();
        let evo = store.view(&line);
        let manager = MnhfManager::new();
        let view = MnhfView {
            manager: &manager,
            params: &p,
            chain: &line,
            store: &evo,
        };
        assert_eq!(view.signals_stage(Some(BlockId(11))).unwrap(), historic, "{network:?}");
        for bit in [10, 11, 12] {
            let r = view.process_block(&block(&[bit]), BlockId(12), true);
            assert_eq!(reason(r), "bad-mnhf-duplicate", "{network:?} bit {bit}");
        }
        let at12 = view.process_block(&block(&[5]), BlockId(12), false).unwrap();
        assert_eq!(at12.row, Some(signals(&[(5, 12), (10, 1), (11, 2), (12, 3)])));
    }
}
