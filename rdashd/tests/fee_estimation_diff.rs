//! MP2 S3 (DEC-2693): rdashd's fee estimator against dashd's, in lockstep on regtest. A seeded
//! stream of `OP_TRUE` spends across Core's fee buckets goes to both nodes in one order; dashd
//! mines, some blocks everything it holds and others a chosen subset (`generateblock`), so
//! low-fee spends wait or never confirm; rdashd takes each block by `submitblock`. Both nodes
//! must answer every `sendrawtransaction` alike, hold the same pool and tip after every block,
//! and answer `estimatesmartfee` (every mode) and `estimaterawfee` (every threshold) byte for
//! byte: after every block, inside some blocks, and after a clean restart of both nodes, each
//! then reading its own `fee_estimates.dat`.
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use common::mine::{parse_hex, spend, txid};
use common::pair::*;
use dash_args::univalue::SettingsValue as UniValue;

const SEED: u64 = 0x4d50_3253_3364_6966;
const SETUP_BLOCKS: u64 = 110;
const STREAM_BLOCKS: u64 = 120;
const PLAIN_UNTIL: u64 = 80;
const PLAIN_EVERY: u64 = 5;
const MID_BLOCK_EVERY: u64 = 10;
const RESTART_AFTER: u64 = 105;
const FAN_OUT: usize = 60;
const MIN_RATE: f64 = 1_100.0;
const MAX_RATE: f64 = 5_000_000.0;
const STUCK_BELOW: i64 = 4_000;
const SMALL_OUTPUT: i64 = 1_000;

const SMART_TARGETS: [u32; 12] = [0, 1, 2, 3, 6, 12, 24, 48, 144, 504, 1008, 1009];
const SMART_MODES: [&str; 3] = ["", r#", "conservative""#, r#", "economical""#];
const RAW_TARGETS: [u32; 7] = [1, 2, 6, 12, 24, 144, 1008];
const RAW_THRESHOLDS: [&str; 3] = ["", ", 0.5", ", 0.95"];
const EDGE_RAW_TARGETS: [u32; 3] = [0, 48, 1009];
const EDGE_RAW_THRESHOLDS: [&str; 3] = [", 0.0", ", 1.0", ", 1.5"];
const EDGE_SMART: [&str; 2] = [r#"[6, "unset"]"#, r#"[6, "thrifty"]"#];

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn log_uniform(&mut self, lo: f64, hi: f64) -> i64 {
        let unit = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        (lo.ln() + unit * (hi.ln() - lo.ln())).exp() as i64
    }
}

#[derive(Clone, Copy)]
struct Coin {
    txid: [u8; 32],
    vout: u32,
    value: i64,
}

struct Pending {
    txid: String,
    rate: i64,
    stuck: bool,
    change: Vec<Coin>,
}

fn display(id: &[u8; 32]) -> String {
    id.iter().rev().map(|b| format!("{b:02x}")).collect()
}

fn internal(id: &str) -> [u8; 32] {
    let mut bytes = parse_hex(id);
    bytes.reverse();
    bytes.try_into().unwrap()
}

/// `method(params)` on one node under `Connection: close`: its `result`, which must not be an error.
fn rpc(port: u16, method: &str, params: &str) -> UniValue {
    let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
    let headers = format!("{AUTH}Connection: close\r\n");
    let reply = exchange(port, &post_with("/", "HTTP/1.1", &headers, body.as_bytes()));
    let text = String::from_utf8(reply).unwrap();
    let body = text.split_once("\r\n\r\n").unwrap().1;
    let reply = UniValue::read(body.strip_suffix("<closed>").unwrap_or(body).as_bytes())
        .unwrap_or_else(|| panic!("{method} on {port}: {text}"));
    assert_eq!(field(&reply, "error"), UniValue::Null, "{method} {params} on {port}: {text}");
    field(&reply, "result")
}

fn has_feerate(v: &UniValue) -> bool {
    matches!(v, UniValue::Obj(fields) if fields.iter().any(|(k, _)| k == "feerate"))
}

/// The largest `key` in an `estimaterawfee` result's buckets, over every horizon.
fn bucket_max(result: &UniValue, key: &str) -> f64 {
    let UniValue::Obj(horizons) = result else {
        return 0.0;
    };
    let buckets = horizons.iter().filter_map(|(_, horizon)| match horizon {
        UniValue::Obj(fields) => Some(fields.iter().map(|(_, bucket)| bucket)),
        _ => None,
    });
    buckets
        .flatten()
        .filter_map(|bucket| match bucket {
            UniValue::Obj(fields) => fields.iter().find(|(k, _)| k == key),
            _ => None,
        })
        .map(|(_, v)| v.write().parse::<f64>().unwrap())
        .fold(0.0, f64::max)
}

#[derive(Default)]
struct Tally {
    after_block: usize,
    mid_block: usize,
    after_restart: usize,
    edges: usize,
    sends: usize,
    mined: usize,
    first_feerates: Option<u64>,
    max_inmempool: f64,
    max_leftmempool: f64,
    reply_hash: u64,
}

struct Run {
    pair: Pair,
    rng: SplitMix,
    pool: Vec<Coin>,
    coinbases: Vec<Coin>,
    pending: Vec<Pending>,
    height: u64,
    tally: Tally,
}

impl Run {
    fn ports(&self) -> (u16, u16) {
        (self.pair.ports[0], self.pair.ports[1])
    }

    fn fail_on_difference(&self, stage: &str) {
        assert!(
            self.pair.failures.is_empty(),
            "first difference at height {} ({stage}):\n{}",
            self.height,
            self.pair.failures.join("\n")
        );
    }

    /// The fee set and both tips, with the argument edges when `edges`, compared byte for byte;
    /// returns the number of calls outside the edges.
    fn compare(&mut self, stage: &str, edges: bool) -> usize {
        let h = self.height;
        let mut calls: Vec<(String, &str, String)> = Vec::new();
        for target in SMART_TARGETS {
            for mode in SMART_MODES {
                let params = format!("[{target}{mode}]");
                calls.push((
                    format!("{stage} h{h} estimatesmartfee {params}"),
                    "estimatesmartfee",
                    params,
                ));
            }
        }
        for target in RAW_TARGETS {
            for threshold in RAW_THRESHOLDS {
                let params = format!("[{target}{threshold}]");
                calls.push((
                    format!("{stage} h{h} estimaterawfee {params}"),
                    "estimaterawfee",
                    params,
                ));
            }
        }
        calls.push((format!("{stage} h{h} getblockcount"), "getblockcount", "[]".into()));
        calls.push((format!("{stage} h{h} getbestblockhash"), "getbestblockhash", "[]".into()));
        let core_calls = calls.len();
        if edges {
            for target in EDGE_RAW_TARGETS {
                for threshold in EDGE_RAW_THRESHOLDS {
                    let params = format!("[{target}{threshold}]");
                    calls.push((
                        format!("{stage} h{h} estimaterawfee {params}"),
                        "estimaterawfee",
                        params,
                    ));
                }
            }
            for params in EDGE_SMART {
                calls.push((
                    format!("{stage} h{h} estimatesmartfee {params}"),
                    "estimatesmartfee",
                    params.to_owned(),
                ));
            }
            self.tally.edges += calls.len() - core_calls;
        }
        let results = diff_chunks_closing(&mut self.pair, &calls);
        self.fail_on_difference(stage);
        assert_eq!(results[core_calls - 2].write(), h.to_string());
        for ((_, method, params), result) in calls.iter().zip(&results) {
            if *method == "estimaterawfee" {
                let tally = &mut self.tally;
                tally.max_inmempool = tally.max_inmempool.max(bucket_max(result, "inmempool"));
                tally.max_leftmempool =
                    tally.max_leftmempool.max(bucket_max(result, "leftmempool"));
            }
            if method.starts_with("estimate") {
                for b in format!("{params}{}", result.write()).bytes() {
                    self.tally.reply_hash =
                        (self.tally.reply_hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
                }
            }
        }
        let feerate = |target: u32, mode: usize| {
            let at = SMART_TARGETS.iter().position(|t| *t == target).unwrap() * 3 + mode;
            has_feerate(&results[at])
        };
        if self.tally.first_feerates.is_none()
            && [2, 6, 12].iter().all(|t| (1..3).all(|m| feerate(*t, m)))
        {
            self.tally.first_feerates = Some(h);
        }
        core_calls
    }

    /// Both pools hold exactly the stream's pending spends.
    fn compare_pools(&self, stage: &str) {
        let (core, ours) = self.ports();
        let set = |port| -> BTreeSet<String> {
            let pool = rpc(port, "getrawmempool", "[]");
            pool.get_values().unwrap().iter().map(|v| v.get_str().unwrap().to_owned()).collect()
        };
        let expected: BTreeSet<String> = self.pending.iter().map(|p| p.txid.clone()).collect();
        let (theirs, mine) = (set(core), set(ours));
        assert!(
            theirs == expected && mine == expected,
            "finding at height {} ({stage}): pools differ\n  only dashd  {:?}\n  only rdashd {:?}\n  \
             unexpected in dashd {:?}",
            self.height,
            theirs.difference(&mine).collect::<Vec<_>>(),
            mine.difference(&theirs).collect::<Vec<_>>(),
            theirs.symmetric_difference(&expected).collect::<Vec<_>>()
        );
    }

    /// A spend of `inputs` at `rate` duff/kB to `outputs` outputs, the first `change` of them
    /// sharing what the fee and the small rest leave.
    fn spend_of(
        &mut self,
        inputs: Vec<Coin>,
        outputs: usize,
        change: usize,
        rate: i64,
    ) -> (Vec<u8>, Pending) {
        let k = change;
        let refs: Vec<_> = inputs.iter().map(|c| (c.txid, c.vout)).collect();
        let size = spend(&refs, &vec![0; outputs]).len() as i64;
        let fee = rate * size / 1000;
        let total: i64 = inputs.iter().map(|c| c.value).sum();
        let spare = total - fee - SMALL_OUTPUT * (outputs - k) as i64;
        assert!(spare > (k as i64) * 1_000_000, "coins ran dry");
        let share = spare / k as i64;
        let mut values = vec![share; k];
        values[0] += spare - share * k as i64;
        values.resize(outputs, SMALL_OUTPUT);
        let tx = spend(&refs, &values);
        let id = txid(&tx);
        let change = (0..k)
            .map(|i| Coin {
                txid: id,
                vout: i as u32,
                value: values[i],
            })
            .collect();
        let stuck = rate < STUCK_BELOW && self.rng.below(2) == 0;
        (
            tx,
            Pending {
                txid: display(&id),
                rate,
                stuck,
                change,
            },
        )
    }

    fn stream_tx(&mut self) -> (Vec<u8>, Pending) {
        let k = (1 + self.rng.below(3) as usize).min(self.pool.len());
        let inputs = (0..k)
            .map(|_| {
                let i = self.rng.below(self.pool.len() as u64) as usize;
                self.pool.swap_remove(i)
            })
            .collect();
        let outputs = k.max(4) + self.rng.below(30) as usize;
        let rate = self.rng.log_uniform(MIN_RATE, MAX_RATE);
        self.spend_of(inputs, outputs, k, rate)
    }

    fn send(&mut self, txs: Vec<(Vec<u8>, Pending)>) {
        if txs.is_empty() {
            return;
        }
        let h = self.height;
        let calls: Vec<(String, &str, String)> = txs
            .iter()
            .map(|(tx, p)| {
                let hex = common::mine::hex(tx);
                (
                    format!("h{h} sendrawtransaction {}", p.txid),
                    "sendrawtransaction",
                    format!(r#"["{hex}"]"#),
                )
            })
            .collect();
        let results = diff_chunks_closing(&mut self.pair, &calls);
        self.fail_on_difference("send");
        for ((_, p), result) in txs.into_iter().zip(results) {
            assert_eq!(
                result.get_str().ok(),
                Some(p.txid.as_str()),
                "dashd refused a stream spend"
            );
            self.pending.push(p);
        }
        self.tally.sends += calls.len();
    }

    /// dashd mines one block (everything when `plain`, else the chosen subset), rdashd takes it by
    /// `submitblock`, and the stream's state follows the block.
    fn mine(&mut self, plain: bool) {
        let (core, ours) = self.ports();
        let hash = if plain {
            rpc(core, "generatetodescriptor", r#"[1, "raw(51)"]"#).get_values().unwrap()[0].clone()
        } else {
            let floor = self.rng.log_uniform(1_000.0, 200_000.0);
            let chosen: Vec<String> = self
                .pending
                .iter()
                .filter(|p| !p.stuck && p.rate >= floor)
                .map(|p| format!(r#""{}""#, p.txid))
                .collect();
            let block =
                rpc(core, "generateblock", &format!(r#"["raw(51)", [{}]]"#, chosen.join(",")));
            field(&block, "hash")
        };
        let hash = hash.get_str().unwrap().to_owned();
        let hex = rpc(core, "getblock", &format!(r#"["{hash}", 0]"#));
        let block = rpc(core, "getblock", &format!(r#"["{hash}", 2]"#));
        let submitted = rpc(ours, "submitblock", &format!("[{}]", hex.write()));
        assert_eq!(submitted, UniValue::Null, "finding: rdashd refused dashd's block {hash}");
        self.height += 1;
        assert_eq!(field(&block, "height").write(), self.height.to_string());
        let txs = field(&block, "tx");
        let txs = txs.get_values().unwrap();
        let coinbase_out = field(txs[0], "vout").get_values().unwrap()[0].clone();
        assert_eq!(field(&field(&coinbase_out, "scriptPubKey"), "hex").get_str().unwrap(), "51");
        self.coinbases.push(Coin {
            txid: internal(field(txs[0], "txid").get_str().unwrap()),
            vout: 0,
            value: field(&coinbase_out, "valueSat").get_int64().unwrap(),
        });
        let in_block: BTreeSet<String> =
            txs[1..].iter().map(|tx| field(tx, "txid").get_str().unwrap().to_owned()).collect();
        let before = self.pending.len();
        let (mined, waiting): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.pending).into_iter().partition(|p| in_block.contains(&p.txid));
        assert_eq!(mined.len(), in_block.len(), "dashd mined a spend the stream never sent");
        assert_eq!(before, mined.len() + waiting.len());
        self.tally.mined += mined.len();
        self.pool.extend(mined.into_iter().flat_map(|p| p.change));
        self.pending = waiting;
        if let Some(mature) = self.height.checked_sub(99).filter(|h| *h >= 1) {
            self.pool.push(self.coinbases[mature as usize - 1]);
        }
    }

    fn after_block(&mut self) {
        self.compare_pools("after block");
        self.tally.after_block += self.compare("after block", false);
    }

    fn restart(&mut self) {
        self.pair.restart();
        let deadline = Instant::now() + Duration::from_secs(120);
        for port in self.pair.ports {
            while field(&rpc(port, "getmempoolinfo", "[]"), "loaded") != UniValue::Bool(true) {
                assert!(Instant::now() < deadline, "port {port}: the pool never loaded");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        self.compare_pools("after restart");
        self.tally.after_restart += self.compare("after restart", true);
    }
}

#[test]
fn fee_estimates_match_dashd_in_lockstep() {
    let started = Instant::now();
    let mut run = Run {
        pair: Pair::start(&["-acceptnonstdtxn=1"]),
        rng: SplitMix(SEED),
        pool: Vec::new(),
        coinbases: Vec::new(),
        pending: Vec::new(),
        height: 0,
        tally: Tally::default(),
    };
    for _ in 0..SETUP_BLOCKS {
        run.mine(true);
        run.after_block();
    }
    let seeds = std::mem::take(&mut run.pool);
    let fan_out = seeds.into_iter().map(|coin| run.spend_of(vec![coin], FAN_OUT, FAN_OUT, 5_000));
    let fan_out = fan_out.collect();
    run.send(fan_out);
    run.mine(true);
    run.after_block();
    for block in 1..=STREAM_BLOCKS {
        let n = 4 + run.rng.below(37) as usize;
        let txs: Vec<_> = (0..n).map(|_| run.stream_tx()).collect();
        if block % MID_BLOCK_EVERY == 0 {
            let mut txs = txs;
            let rest = txs.split_off(n / 2);
            run.send(txs);
            run.compare_pools("mid block");
            run.tally.mid_block += run.compare("mid block", true);
            run.send(rest);
        } else {
            run.send(txs);
        }
        let plain = block < PLAIN_UNTIL && block % PLAIN_EVERY == 0;
        run.mine(plain);
        run.after_block();
        if block == RESTART_AFTER {
            run.restart();
        }
    }
    let unconfirmed = run.pending.len();
    let tally = &run.tally;
    eprintln!(
        "seed {SEED:#018x}: {} blocks ({SETUP_BLOCKS} setup, 1 coin split, {STREAM_BLOCKS} stream), \
         {} spends sent, {} mined, {unconfirmed} unconfirmed at the end; comparisons {} after \
         blocks, {} mid block, {} after the restart, {} argument edges; largest inmempool {}, \
         leftmempool {}; feerates for targets 2, 6 and 12 in both modes from height {:?}; \
         estimate hash {:#018x}; {:.1?}",
        run.height,
        tally.sends,
        tally.mined,
        tally.after_block,
        tally.mid_block,
        tally.after_restart,
        tally.edges,
        tally.max_inmempool,
        tally.max_leftmempool,
        tally.first_feerates,
        tally.reply_hash,
        started.elapsed()
    );
    assert!(tally.first_feerates.is_some(), "no feerates for short and medium targets");
    assert!(unconfirmed > 0, "every spend confirmed");
    assert!(tally.max_inmempool > 0.0, "no estimaterawfee bucket counted a pooled spend");
    assert!(tally.max_leftmempool > 0.0, "no estimaterawfee bucket counted a spend that left");
    run.pair.finish();
}
