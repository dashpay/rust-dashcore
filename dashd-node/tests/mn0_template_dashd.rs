//! MN0-1's differential (DEC-595): the template `dashd-mining` builds on the node's chain,
//! ground by `grind`, is byte for byte the block dashd v24.0.7 mines on the same chain at
//! the same mock time. Core's `GenerateBlock` grinds from nonce 0 like ours, so
//! `generateblock <output> [] false` returns exactly the block Core would mine; each height's
//! block then goes to both nodes (dashd's `submitblock` answers null, V accepts it), so the next
//! height starts from the same tip. The run covers heights 1–432 (regtest's last block before
//! DIP3, then its first, with a CbTx): the halvings at 150 and 300, TESTDUMMY's signalling from
//! 144, a stretch where the median time past outruns a frozen clock, and three kinds of coinbase
//! script. MN0-2b-3's leg goes on to 504: three DKG cycles past DIP3, every block of both mining
//! windows carrying dashd's (null) commitments.
//!
//! Needs dashd v24.0.7: `DASHD_V24_PATH`, else setup-dashd's cache
//! (`DASHVERSION=24.0.7 python3 contrib/setup-dashd.py`). `SKIP_DASHD_TESTS` skips it.

mod v24;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use dash_clock::Clock;
use dash_consensus::header::HeaderParams;
use dash_consensus::primitives::core_serialize;
use dash_primitives::TxType;
use dash_types::Numeric as _;
use dashd_chainstate::chain::ChainHandle;
use dashd_mining::{
    BlockTemplateSource, ChainTemplateSource, Grind, LastBlockStats, TemplateError, TemplateTxs,
    grind,
};
use dashd_node::logging::Logger;
use dashd_node::sut::NodeSut;
use dashd_node::ui::Ui;
use serde_json::{Value, json};

use v24::{Dashd, T0, dashd_binary, hex, unhex};

/// rpc_generate's regtest P2PKH address.
const P2PKH: &str = "ycwedq2f3sz2Yf9JqZsBCQPxp18WU3Hp4J";
/// `CreateNewBlock`'s log line for an empty mempool's block (`node/miner.cpp:261`).
const CREATE_NEW_BLOCK_LINE: &str = "CreateNewBlock(): total size 1000 txs: 0 fees: 0 sigops 100";

impl Dashd {
    /// The messages of `debug.log`'s lines that start with `prefix`, timestamps cut.
    fn logged(&self, prefix: &str) -> Vec<String> {
        let log = std::fs::read_to_string(self.net_dir().join("debug.log")).unwrap();
        log.lines().filter_map(|l| l.find(prefix).map(|i| l[i..].to_owned())).collect()
    }

    /// The call's `error`, which it must answer.
    fn call_error(&self, method: &str, params: Value) -> Value {
        let reply = self.reply(method, params.clone()).expect("a reply");
        assert!(!reply["error"].is_null(), "dashd {method} {params} succeeded");
        reply["error"].clone()
    }
}

fn start_sut(dir: &Path, network: &str, chain_args: &[&str]) -> NodeSut {
    std::fs::create_dir_all(dir).unwrap();
    let ui = Arc::new(Ui::with_stderr(Arc::new(Logger::new()), Box::new(|_| {})));
    let argv: Vec<&str> =
        [network, "-printtoconsole=0"].into_iter().chain(chain_args.iter().copied()).collect();
    NodeSut::new(dir, &argv, T0, ui).expect("the SUT starts")
}

fn source(sut: &NodeSut, block_version: Option<i32>) -> (ChainHandle, ChainTemplateSource) {
    let chain = sut.chain().expect("V runs").clone();
    let clock: Arc<dyn Clock> = sut.clock().clone();
    let params = Arc::new(sut.params().clone());
    (chain.clone(), ChainTemplateSource::new(chain, params, clock, block_version))
}

/// Both nodes of a test on one temp dir. Fields drop in order: the SUT, then dashd, then the dir;
/// tests borrow the fields, so a destructured temporary never drops the dir under dashd.
struct Harness {
    sut: NodeSut,
    dashd: Dashd,
    _dir: tempfile::TempDir,
}

impl Harness {
    /// `None` when the dashd tests are skipped.
    fn start(dashd_args: &[&str]) -> Option<Harness> {
        Self::start_on(&[], dashd_args)
    }

    /// [`Self::start`] with `chain_args` (the chain's parameters) given to both nodes.
    fn start_on(chain_args: &[&str], dashd_args: &[&str]) -> Option<Harness> {
        let binary = dashd_binary()?;
        let dir = tempfile::tempdir().unwrap();
        let args: Vec<&str> = chain_args.iter().chain(dashd_args).copied().collect();
        let dashd = Dashd::start_with(&binary, &dir.path().join("dashd"), &args);
        let sut = start_sut(&dir.path().join("rdashd"), "-regtest", chain_args);
        Some(Harness {
            sut,
            dashd,
            _dir: dir,
        })
    }
}

/// `last_block_stats` after any assembly of an empty mempool's block, a refused one included.
const RESERVED_STATS: LastBlockStats = LastBlockStats {
    num_txs: 0,
    size: 1000,
};

/// The coinbase outputs the run rotates through: `generateblock`'s argument and its script.
fn outputs(dashd: &Dashd) -> Vec<(String, Vec<u8>)> {
    let script = |addr: &str| {
        unhex(dashd.call("validateaddress", json!([addr]))["scriptPubKey"].as_str().unwrap())
    };
    let p2sh = dashd.call("decodescript", json!(["51"]))["p2sh"].as_str().unwrap().to_owned();
    vec![
        (P2PKH.to_owned(), script(P2PKH)),
        (p2sh.clone(), script(&p2sh)),
        ("raw(51)".to_owned(), vec![0x51]),
    ]
}

/// What a run went through: each block version, and how many blocks `UpdateTime` dated after
/// the clock (the median time past ahead of it).
#[derive(Default)]
struct Seen {
    versions: BTreeSet<i32>,
    raised: u32,
    /// The heights whose block carries quorum commitments, and how many.
    qcs: std::collections::BTreeMap<u32, usize>,
}

/// Mines heights `from..=to` on both nodes and checks every block is the same bytes. The clock
/// moves 150 s a block except over `frozen`, where it stays put and the median time past
/// overtakes it.
fn mine_both(
    dashd: &Dashd,
    sut: &NodeSut,
    chain: &ChainHandle,
    source: &ChainTemplateSource,
    outputs: &[(String, Vec<u8>)],
    heights: std::ops::RangeInclusive<u32>,
    frozen: std::ops::Range<u32>,
) -> Seen {
    let mut seen = Seen::default();
    let pow = *HeaderParams::from_chain_params(sut.params()).unwrap().pow();
    let mut time = T0;
    for h in heights {
        if !frozen.contains(&h) {
            time += 150;
        }
        dashd.call("setmocktime", json!([time]));
        sut.clock().set_mocktime(time);
        let (output, script) = &outputs[h as usize % outputs.len()];
        let core = dashd.call("generateblock", json!([output, [], false]));
        let core_hex = core["hex"].as_str().unwrap();

        let template = source.create_new_block(script, TemplateTxs::None).expect("a template");
        assert_eq!(template.height, h);
        let mut block = template.block;
        let mut tries = 1_000_000;
        assert_eq!(grind(&mut block, &pow, &mut tries, &|| false), Grind::Found);
        assert_eq!(hex(&core_serialize(&block)), core_hex, "height {h}, output {output}");
        assert_eq!(block.hash().to_string(), core["hash"].as_str().unwrap());
        seen.versions.insert(block.header().version());
        let qcs = block
            .txs()
            .iter()
            .filter(|tx| tx.is_special_tx_version() && tx.tx_type() == TxType::QuorumCommitment)
            .count();
        if qcs > 0 {
            seen.qcs.insert(h, qcs);
        }
        seen.raised += u32::from(i64::from(block.header().time()) > time);

        assert_eq!(dashd.call("submitblock", json!([core_hex])), Value::Null, "height {h}");
        let r = chain.process_block(Arc::new(block), true, None, true).recv().expect("V");
        assert!(r.accepted, "height {h}: V refused our block");
        assert_eq!(dashd.call("getbestblockhash", json!([])), core["hash"]);
    }
    seen
}

/// Under `sut::`, the gate's feature-step filter (`[package.metadata.gate]`).
mod sut {
    use super::*;

    #[test]
    fn templates_equal_dashds_blocks_through_dip3s_first() {
        let Some(h) = Harness::start(&[]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let (chain, source) = source(sut, None);
        assert_eq!(source.last_block_stats(), None);
        let outputs = outputs(dashd);

        // Block 432 is DIP3's first: the CbTx and the window's commitments.
        let seen = mine_both(dashd, sut, &chain, &source, &outputs, 1..=432, 200..260);
        // TESTDUMMY (bit 28) is signalled from 144 (STARTED) through 431 (LOCKED_IN).
        assert_eq!(seen.versions.into_iter().collect::<Vec<_>>(), [0x2000_0000, 0x3000_0000]);
        assert!(seen.raised > 0, "no block dated by the median time past");
        // Core logged its line once per template: the source's constant below DIP3.
        let logged = dashd.logged("CreateNewBlock(): total size");
        assert_eq!(logged[..431], [CREATE_NEW_BLOCK_LINE; 431]);
        assert_eq!(logged.len(), 432);
        let stats = source.last_block_stats().expect("a template at 432");
        assert_eq!(
            logged[431],
            format!(
                "CreateNewBlock(): total size {} txs: {} fees: 0 sigops 100",
                stats.size, stats.num_txs
            )
        );
    }

    /// MN0-2b-3, E-a (OD-CP-115 R1-2): DIP3 at 48 and DIP0024 out of reach, so the CbTx before
    /// V20 (era E1) from its first block at 48, through 200. Every template is dashd's block.
    #[test]
    fn templates_equal_dashds_blocks_from_dip3_at_48() {
        let chain_args = ["-dip3params=48:48", "-testactivationheight=dip0024@1000"];
        let Some(h) = Harness::start_on(&chain_args, &[]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let (chain, source) = source(sut, None);
        let outputs = outputs(dashd);
        let seen = mine_both(dashd, sut, &chain, &source, &outputs, 1..=200, 100..140);
        assert!(seen.raised > 0, "no block dated by the median time past");
        assert!(!seen.qcs.is_empty(), "no commitments mined by 200");
    }

    /// BL-712, MN0-3 (OD-CP-124 Q5, OD-CP-125 R5): V24 active by signalling while V20 is not
    /// (legal: MN_RR at V20's height, `chainparams.cpp:970-972`). With DIP0008 on, the CbTx is
    /// version 2, not the asset-unlock version 4 V24 gives only with V20 (`node/miner.cpp:
    /// 287-295`), and every template is dashd's block.
    #[test]
    fn templates_equal_dashds_blocks_with_v24_active_before_v20() {
        let chain_args = [
            "-dip3params=2:2",
            "-vbparams=v24:0:999999999999:20:10:8:6:5:0",
            "-testactivationheight=dip0008@2",
            "-testactivationheight=v20@1000",
            "-testactivationheight=mn_rr@1000",
        ];
        let Some(h) = Harness::start_on(&chain_args, &[]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let (chain, source) = source(sut, None);
        let outputs = outputs(dashd);
        let tip = 60;
        mine_both(dashd, sut, &chain, &source, &outputs, 1..=tip, 0..0);
        let info = dashd.call("getdeploymentinfo", json!([]));
        assert_eq!(info["deployments"]["v24"]["active"], json!(true), "{info}");
        assert_eq!(info["deployments"]["v20"]["active"], json!(false), "{info}");
        let eras = chain
            .query(|q| {
                let (tip, _) = q.chain.private_tip().expect("a tip");
                dashd_mining::evo::Eras::after(&q.deployments, tip.id).expect("reads")
            })
            .recv()
            .expect("V serves");
        assert!(eras.v24 && !eras.v20 && eras.dip8, "{eras:?}");
        let template = source.create_new_block(&[0x51], TemplateTxs::None).expect("a template");
        let payload = template.block.txs()[0].extra_payload().to_vec();
        assert_eq!(payload[..2], [2, 0], "CbTx version 2");
    }

    /// MN0-2b-3: past DIP3's first block through three DKG cycles of default regtest (432, 456,
    /// 480), so both mining windows of each: `llmq_test`'s and `llmq_test_dip0024`'s, with their
    /// boundary heights (441/442/450/451 and 443/444/452/453 in the first). Every template is
    /// dashd's block, commitments included. Default regtest registers no masternode, so every
    /// commitment is null (OD-CP-60's caveat; non-null roots are the recorded network's,
    /// `dashd-chainstate`'s `with_qc` test).
    #[test]
    fn templates_equal_dashds_blocks_through_three_dkg_cycles() {
        let Some(h) = Harness::start(&[]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let (chain, source) = source(sut, None);
        let outputs = outputs(dashd);
        let seen = mine_both(dashd, sut, &chain, &source, &outputs, 1..=504, 200..260);
        let mut expected = std::collections::BTreeMap::new();
        for cycle in [432, 456, 480] {
            for (offset, count) in (10..=20).map(|o| {
                (
                    o,
                    if o < 12 {
                        3
                    } else if o < 19 {
                        5
                    } else {
                        2
                    },
                )
            }) {
                expected.insert(cycle + offset, count);
            }
        }
        assert_eq!(seen.qcs, expected, "the commitments mined at each height");
        for h in [441, 442, 443, 444, 450, 451, 452, 453] {
            assert_eq!(seen.qcs.contains_key(&h), (442..=452).contains(&h), "height {h}");
        }
    }

    #[test]
    fn block_version_overrides_equal_dashds() {
        let Some(h) = Harness::start(&["-blockversion=1337"]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let args = dash_args::ArgsManager::new();
        dashd_node::init::setup_server_args(&args);
        args.parse_parameters(&["rdashd", "-regtest", "-blockversion=1337"]).unwrap();
        let version = dashd_mining::block_version_arg(&args, sut.params()).unwrap();
        assert_eq!(version, Some(1337));
        let (chain, source) = source(sut, version);
        let outputs = outputs(dashd);
        let seen = mine_both(dashd, sut, &chain, &source, &outputs, 1..=5, 0..0);
        assert_eq!(seen.versions.into_iter().collect::<Vec<_>>(), [1337]);
    }

    /// A template `TestBlockValidity` refuses fails with Core's text: version 1 is below BIP34's
    /// floor from height 1 on regtest.
    #[test]
    fn a_refused_template_fails_with_cores_text() {
        let Some(h) = Harness::start(&["-blockversion=1"]) else {
            return;
        };
        let (sut, dashd) = (&h.sut, &h.dashd);
        let (_, source) = source(sut, Some(1));
        let core = dashd.call_error("generateblock", json!([P2PKH, [], false]));
        let script = outputs(dashd).swap_remove(0).1;
        match source.create_new_block(&script, TemplateTxs::None) {
            Err(TemplateError::Failed(msg)) => {
                assert_eq!(core, json!({"code": -1, "message": msg}));
            }
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("a template"),
        }
        // Core sets the counters before its TestBlockValidity.
        assert_eq!(source.last_block_stats(), Some(RESERVED_STATS));
    }

    /// Off regtest the next work is not the tip's: testnet's block 1, more than two spacings after
    /// its 2014 genesis (`0x1e0ffff0`), takes the minimum-difficulty powLimit, `0x1e0fffff`.
    #[test]
    fn testnet_height_one_takes_the_min_difficulty_bits() {
        let dir = tempfile::tempdir().unwrap();
        let sut = start_sut(&dir.path().join("rdashd"), "-testnet", &[]);
        let (chain, source) = source(&sut, None);
        let genesis_bits = chain
            .query(|q| {
                let (tip, _) = q.chain.private_tip().unwrap();
                q.chain.complete().unwrap().header(tip.id).bits.to_base()
            })
            .recv()
            .unwrap();
        assert_eq!(genesis_bits, 0x1e0f_fff0);
        let template = source.create_new_block(&[0x51], TemplateTxs::None).unwrap();
        assert_eq!((template.height, template.block.header().bits()), (1, 0x1e0f_ffff));
    }
}
