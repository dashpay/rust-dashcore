//! The mempool's transaction rejects on a live dashd and a live rdashd (PLAN M5 exit 4): the cases
//! of [`crate::chain::payload_rejects::mempool`], each asked of both nodes by RPC.
//!
//! Both nodes of a policy get the same arguments and the same blocks, and must agree on the tip and
//! its coins before a case runs. A case's control must be allowed. The case's whole
//! `testmempoolaccept` reply must be the same on both and refuse it with the case's reason. Then
//! `sendrawtransaction` must refuse it with the same code and message: that message has the reject's
//! own string, which `testmempoolaccept` rewrites for a missing input, and its debug text.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use super::dashd::Process;
use super::trial::to_hex;
use super::version::{Dashd, private_dir};
use crate::chain::payload_rejects::mempool::{Ask, Policy, Prepared, Try, prepare, send_error};

/// The fields of `gettxoutsetinfo muhash` that are the chain's, not a store's.
const COINS: [&str; 6] = ["height", "bestblock", "txouts", "bogosize", "muhash", "total_amount"];

/// What both nodes answered a case with.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// The transaction's `testmempoolaccept` entry.
    pub reply: Value,
    /// `sendrawtransaction`'s error, `{code, message}`; null for a case the mempool takes, which is
    /// not sent.
    pub error: Value,
}

/// Each case's answer, or how the two nodes missed it.
pub type Answers = BTreeMap<&'static str, Result<Answer, String>>;

/// The rdashd of the checkout at `repo`, which cargo builds first: never an older binary.
pub fn build_rdashd(repo: &Path) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(repo)
        .args(["build", "--locked", "-p", "rdashd", "--bin", "rdashd"])
        .arg("--message-format=json-render-diagnostics")
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cargo build: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo build -p rdashd: {}", out.status));
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|m| m["target"]["name"] == "rdashd")
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .ok_or_else(|| "cargo named no rdashd".into())
}

/// Every case on `dashd` and `rdashd`, their datadirs in `dir`. `Err` if the chain could not be set
/// up alike; the nodes are down either way.
pub fn run(dashd: &Dashd, rdashd: &Path, dir: &Path) -> Result<Answers, String> {
    let prepared = prepare()?;
    std::thread::scope(|s| {
        let runs = Policy::ALL.map(|policy| {
            let prepared = &prepared;
            s.spawn(move || run_policy(policy, prepared, &dashd.binary, rdashd, dir))
        });
        let mut answers = Answers::new();
        for (run, policy) in runs.into_iter().zip(Policy::ALL) {
            let run = run.join().map_err(|_| format!("{}: panicked", policy.name()))?;
            answers.extend(run.map_err(|e| format!("{}: {e}", policy.name()))?);
        }
        Ok(answers)
    })
}

/// A dashd and an rdashd on the same arguments, with the names their errors go by.
struct Nodes([(&'static str, Process); 2]);

impl Nodes {
    fn start(
        policy: Policy,
        prepared: &Prepared,
        dashd: &Path,
        rdashd: &Path,
        dir: &Path,
    ) -> Result<Nodes, String> {
        let mut args = prepared.args.clone();
        args.extend(policy.args().iter().map(|&a| a.to_owned()));
        let start = |name: &'static str, binary: &Path| {
            let datadir = private_dir(dir, &format!("{}-{name}", policy.name()))?;
            let node = Process::start(binary, &datadir, &args, prepared.mocktime);
            Ok::<_, String>((name, node.map_err(|e| format!("{name}: {e}"))?))
        };
        Ok(Nodes([start("dashd", dashd)?, start("rdashd", rdashd)?]))
    }

    /// `method(params)` on both: the reply, or the error as `{code, message}`. `Err` where they
    /// differ.
    fn same(&self, method: &str, params: &Value) -> Result<Result<Value, Value>, String> {
        let ask = |(name, node): &(&str, Process)| {
            let reply = node.rpc().call(method, params.clone()).map_err(|e| format!("{name}: {e}"));
            Ok::<_, String>(reply?.map_err(|e| json!({"code": e.code, "message": e.message})))
        };
        let (core, node) = (ask(&self.0[0])?, ask(&self.0[1])?);
        if core != node {
            return Err(format!("{method}: dashd {core:?}, rdashd {node:?}"));
        }
        Ok(core)
    }

    /// [`Nodes::same`], which must be a reply.
    fn reply(&self, method: &str, params: &Value) -> Result<Value, String> {
        self.same(method, params)?.map_err(|e| format!("{method}: {e}"))
    }

    /// Both take `block`.
    fn submit(&self, block: &[u8]) -> Result<(), String> {
        match self.reply("submitblock", &json!([to_hex(block)]))? {
            Value::Null => Ok(()),
            refused => Err(format!("submitblock: {refused}")),
        }
    }

    /// Both have the block at `height` as their tip, and the same coins.
    fn agree(&self, height: usize) -> Result<(), String> {
        self.reply("getbestblockhash", &json!([]))?;
        let coins = |i: usize| {
            let (name, node) = &self.0[i];
            let info = node.rpc().ok("gettxoutsetinfo", json!(["muhash"]));
            let info = info.map_err(|e| format!("{name}: {e}"))?;
            Ok::<_, String>(COINS.map(|field| info[field].clone()))
        };
        let (core, node) = (coins(0)?, coins(1)?);
        if core != node || core[0] != json!(height) || core.contains(&Value::Null) {
            return Err(format!("the coins at {height}: dashd {core:?}, rdashd {node:?}"));
        }
        Ok(())
    }

    /// `tx`'s `testmempoolaccept` entry.
    fn test(&self, tx: &[u8], ask: Ask) -> Result<Value, String> {
        let mut params = vec![json!([to_hex(tx)])];
        params.extend((ask != Ask::Capped).then(|| json!(0)));
        match &self.reply("testmempoolaccept", &Value::from(params))? {
            Value::Array(entries) if entries.len() == 1 => Ok(entries[0].clone()),
            reply => Err(format!("testmempoolaccept: {reply}")),
        }
    }

    fn case(&self, case: &Try) -> Result<Answer, String> {
        let control =
            self.test(&case.control, case.ask).map_err(|e| format!("the control: {e}"))?;
        if control["allowed"] != json!(true) {
            return Err(format!("both refuse the control: {control}"));
        }
        if case.ask == Ask::Mined {
            let txid =
                self.reply("decoderawtransaction", &json!([to_hex(&case.tx)]))?["txid"].clone();
            if self.reply("gettxout", &json!([txid, 0, false]))?.is_null() {
                return Err("its output is not in the chain".into());
            }
        }
        let reply = self.test(&case.tx, case.ask)?;
        let Some(reason) = case.reason else {
            return match reply["allowed"] == json!(true) {
                true => Ok(Answer {
                    reply,
                    error: Value::Null,
                }),
                false => Err(format!("both refuse it: {reply}")),
            };
        };
        if reply["allowed"] != json!(false) || reply["reject-reason"] != json!(reason) {
            return Err(format!("both answer {reply}, not {reason}"));
        }
        let mut params = vec![json!(to_hex(&case.tx))];
        params.extend((case.ask != Ask::Capped).then(|| json!(0)));
        let Err(error) = self.same("sendrawtransaction", &Value::from(params))? else {
            return Err("both take it from sendrawtransaction".into());
        };
        let message = error["message"].as_str().unwrap_or_default();
        if !message.starts_with(send_error(reason)) {
            return Err(format!("sendrawtransaction: {error}, not {}", send_error(reason)));
        }
        Ok(Answer {
            reply,
            error,
        })
    }

    fn stop(self) -> Result<(), String> {
        self.0
            .into_iter()
            .try_for_each(|(name, node)| node.stop().map_err(|e| format!("{name}: {e}")))
    }
}

fn run_policy(
    policy: Policy,
    prepared: &Prepared,
    dashd: &Path,
    rdashd: &Path,
    dir: &Path,
) -> Result<Answers, String> {
    let nodes = Nodes::start(policy, prepared, dashd, rdashd, dir)?;
    let mut asked = Vec::new();
    let ended = ask(&nodes, policy, prepared, &mut asked);
    ended.map_err(|e| {
        match asked.iter().find_map(|(name, a)| Some((name, a.as_ref().err()?))) {
            Some((name, missed)) => format!("{e}; the first case missed is {name}: {missed}"),
            None => e,
        }
    })?;
    nodes.stop()?;
    Ok(asked.into_iter().collect())
}

/// Every case of `policy` in turn, each on its tip. `Err` where the nodes part between cases, as
/// they do once a case has stopped one.
fn ask(
    nodes: &Nodes,
    policy: Policy,
    prepared: &Prepared,
    asked: &mut Vec<(&'static str, Result<Answer, String>)>,
) -> Result<(), String> {
    let mut tip = 0;
    for (&height, tries) in &prepared.tries {
        for (at, block) in (tip + 1..).zip(&prepared.blocks[tip..height]) {
            nodes.submit(block).map_err(|e| format!("the block at {at}: {e}"))?;
        }
        tip = height;
        nodes.agree(height)?;
        for case in tries.iter().filter(|t| t.policy == policy) {
            asked.push((case.name, nodes.case(case)));
        }
    }
    let pool = nodes.reply("getrawmempool", &json!([]))?;
    if pool != json!([]) {
        return Err(format!("a case left {pool} in the mempool"));
    }
    Ok(())
}
