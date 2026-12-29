//! What `submitblock`, `submitheader` and `getblocktemplate`'s proposal mode answer to the census's
//! refused blocks (NFR-CEQ-07), on a live dashd and a live rdashd by RPC.
//!
//! A [`Walk`] is a chain and the ops a session ran on it, with the session's answers: a main leg's
//! ([`leg_walk`]), a reject seed's or a payload session's ([`cut_walks`]). Each walk runs three
//! times, on new nodes, and both nodes must answer every op alike (`Way`): as it was, with every
//! refused block's proposal and header asked before it, and with them asked after it. dashd's
//! answers must be the session's too, except where an earlier extra call may change them
//! (`Way::keeps`). S3is's walks run only as they were.
//!
//! [`Answers`] holds what each call answered and to which case. `census/mining-answers.json` lists
//! it, with the walks run and what was left out.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use dash_oracle_sys::ChainOp;
use serde_json::{Value, json};

use super::dashd::Process;
use super::leg::LegLog;
use super::version::{Dashd, private_dir};
use crate::chain::core::Schedule;
use crate::chain::generate::SPORKS_ADMITTED;
use crate::chain::intent::{Program, chain_encodings};
use crate::chain::payload_rejects::{Asked, Session, Start, cases as payload_cases};
use crate::chain::reject_seeds;
use crate::chain::run::{End, Mode, Runner, op_kind};
use crate::chain::xcheck::compare::{
    Answer, dashd_answer, dashd_answers_equal, replies_equal, session_answer,
};
use crate::chain::xcheck::opmap::{Mapped, map};
use crate::chain::xcheck::{self, Binary, Kind};

/// Pairs of nodes at a time.
const PAIRS: usize = 4;

/// The chain a walk starts on.
#[derive(Clone, Debug)]
enum Base {
    /// A cut's, at its recent or its old clock.
    Cut {
        schedule: Schedule,
        old: bool,
    },
    /// These blocks on regtest's genesis, with these arguments.
    Blocks {
        args: Vec<String>,
        clock: i64,
        blocks: Vec<ChainOp>,
    },
}

/// A chain and the ops a session ran on it.
#[derive(Clone, Debug)]
pub struct Walk {
    pub name: String,
    base: Base,
    ops: Vec<Asked>,
}

impl Walk {
    fn ways(&self) -> &'static [Way] {
        match self.base {
            Base::Cut {
                schedule: Schedule::S3is,
                ..
            } => &[Way::Plain],
            _ => &[Way::Plain, Way::HeaderFirst, Way::BlockFirst],
        }
    }
}

/// How a walk asks a refused block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// As the session did.
    Plain,
    /// Its proposal, its header and the block, then each again.
    HeaderFirst,
    /// The block twice, then its proposal, its header and the block: a node that keeps something
    /// of a refused block shows it before the header is given.
    BlockFirst,
}

impl Way {
    fn name(self) -> &'static str {
        match self {
            Way::Plain => "as it was",
            Way::HeaderFirst => "header first",
            Way::BlockFirst => "block first",
        }
    }

    /// The calls asked before and after a refused block.
    fn calls(self, asked: &Asked) -> [Vec<ChainOp>; 2] {
        let Some([proposal, header, block]) = three_calls(asked) else {
            return [vec![], vec![]];
        };
        match self {
            Way::Plain => [vec![], vec![]],
            Way::HeaderFirst => {
                [vec![proposal.clone(), header.clone()], vec![proposal, header, block]]
            }
            Way::BlockFirst => [vec![], vec![block.clone(), proposal, header, block]],
        }
    }

    /// Whether dashd must answer `asked` as it did in the session: always as it was, and else
    /// unless it is a header or a proposal refused there, which may know more headers here.
    ///
    /// The earlier header may change dashd's answer to three other ops too, and no walk has one
    /// yet: a block in conflict with a ChainLock, header first; a block on a refused block whose
    /// header is good; and `invalidateblock`, `reconsiderblock` or `preciousblock` of such a
    /// refused block. A walk that gets one needs an exemption here.
    fn keeps(self, asked: &Asked) -> bool {
        self == Way::Plain
            || !refused(asked)
            || !matches!(asked.op, ChainOp::Header(_) | ChainOp::Proposal(_))
    }
}

/// One of the three calls, and not taken.
fn refused(asked: &Asked) -> bool {
    call(&asked.op).is_some() && asked.answer != Ok(Value::Null)
}

/// Per call, each answer and the cases it was given to.
pub type Answers = BTreeMap<&'static str, BTreeMap<String, BTreeSet<String>>>;

/// What the walks gave.
#[derive(Debug, Default)]
pub struct Outcome {
    pub answers: Answers,
    /// The ops asked of both nodes, and the walks run whole.
    pub ops: usize,
    pub walks: usize,
    /// Each other walk: where the nodes answer differently, or dashd and the session, or a fault.
    pub missed: Vec<String>,
    /// The sessions with an op no RPC runs: which, and what of them ran.
    pub left_out: BTreeMap<String, String>,
}

impl Outcome {
    fn take(&mut self, name: &str, ran: Result<(Answers, usize), String>) {
        match ran {
            Ok((answers, ops)) => {
                self.walks += 1;
                self.ops += ops;
                for (call, given) in answers {
                    let all = self.answers.entry(call).or_default();
                    for (answer, cases) in given {
                        all.entry(answer).or_default().extend(cases);
                    }
                }
            }
            Err(e) => self.missed.push(format!("{name}: {e}")),
        }
    }

    /// `Err` with the walks that missed, if any did.
    pub fn whole(&self) -> Result<(), String> {
        if self.missed.is_empty() {
            return Ok(());
        }
        let (n, missed) = (self.missed.len(), self.missed.join("\n"));
        Err(format!("{n} walks missed, {} ran whole:\n{missed}", self.walks))
    }

    /// The walks run, per call how many cases got each answer, and what was left out: what
    /// `census/mining-answers.json` lists under `corpus` (`legs` or `cuts`). `Err` where they are
    /// not the listed ones, or a walk missed; with `NODE_L1_WRITE_MINING_ANSWERS` set the file is
    /// written instead.
    pub fn check(&self, corpus: &str) -> Result<(), String> {
        self.whole()?;
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("census/mining-answers.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|_| "{}".into());
        let mut listed: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let counts = |given: &BTreeMap<String, BTreeSet<String>>| -> BTreeMap<String, usize> {
            given.iter().map(|(answer, cases)| (answer.clone(), cases.len())).collect()
        };
        let answers: BTreeMap<_, _> =
            self.answers.iter().map(|(&call, given)| (call, counts(given))).collect();
        let given = json!({"walks": self.walks, "answers": answers, "left_out": self.left_out});
        if std::env::var_os("NODE_L1_WRITE_MINING_ANSWERS").is_some() {
            listed[corpus] = given;
            let text = serde_json::to_string_pretty(&listed).expect("a JSON value") + "\n";
            return std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()));
        }
        match listed[corpus] == given {
            true => Ok(()),
            false => Err(format!("{corpus}: the run gave {given}, not {}'s", path.display())),
        }
    }

    pub fn json(&self) -> Value {
        json!({
            "answers": self.answers,
            "ops": self.ops,
            "walks": self.walks,
            "missed": self.missed,
            "left_out": self.left_out,
        })
    }
}

/// A leg's ops on its own chain, dashd's answers as the session's.
pub fn leg_walk(log: &LegLog) -> Walk {
    let ops = log.ops.iter().map(|o| Asked {
        op: o.op.clone(),
        answer: o.dashd.clone(),
        case: o.trial.as_ref().map(ToString::to_string),
    });
    Walk {
        name: log.name.clone(),
        base: Base::Blocks {
            args: log.chain_args.clone(),
            clock: super::leg::T0,
            blocks: Vec::new(),
        },
        ops: ops.collect(),
    }
}

/// Every reject seed's walk and every payload session's. A seed with an op no RPC runs is cut short
/// there, and the map says what of it runs. `Err` for a walk that refuses nothing.
pub fn cut_walks() -> Result<(Vec<Walk>, BTreeMap<String, String>), String> {
    let (mut walks, mut left_out) = (Vec::new(), BTreeMap::new());
    for (target, schedule, names) in reject_seeds::all().map_err(|e| e.to_string())? {
        let mut runner = Runner::with_mode(dash_oracle_sys::Pin::V24_0, schedule, Mode::Diff)
            .map_err(|e| format!("{target}: {}", e.0))?;
        runner.encoding = chain_encodings()
            .into_iter()
            .find(|&(n, _)| n == target)
            .ok_or_else(|| format!("{target} is not in node-l1/chain-encodings.toml"))?
            .1;
        runner.trace(true);
        for name in names {
            let text = std::fs::read_to_string(reject_seeds::root().join(&name))
                .map_err(|e| format!("{name}: {e}"))?;
            let program = Program::parse(&text).map_err(|e| format!("{name}: {e}"))?;
            let run = runner.run(&program).map_err(|e| format!("{name}: {}", e.0))?;
            if !matches!(run.end, End::Done) {
                return Err(format!("{name}: it ends {:?}", run.end));
            }
            let end = xcheck::excluded(&run.trace);
            let asked = run.trace.into_iter().map(|t| Asked {
                case: Some(name.clone()),
                op: t.op,
                answer: t.step.reply.outcome,
            });
            let ops: Vec<Asked> = asked.take(end.map_or(usize::MAX, |(at, _)| at)).collect();
            let refuses = ops.iter().any(refused);
            if let Some((at, why)) = end {
                let ran = if refuses {
                    format!("the {at} ops before it run")
                } else {
                    "none runs".to_owned()
                };
                left_out.insert(name.clone(), format!("{why}: {ran}"));
            } else if !refuses {
                return Err(format!("{name}: its {} ops refuse nothing", ops.len()));
            }
            if refuses {
                walks.push(Walk {
                    base: Base::Cut {
                        schedule,
                        old: program.old,
                    },
                    ops,
                    name,
                });
            }
        }
    }
    for start in Start::ALL {
        let mut session = Session::open(start)?.ok_or("the evo images are not present")?;
        let base = match start.schedule() {
            Some(schedule) => Base::Cut {
                schedule,
                old: false,
            },
            None => {
                let (args, clock, blocks) = session.low_image();
                Base::Blocks {
                    args,
                    clock,
                    blocks,
                }
            }
        };
        for &tip in start.tips() {
            session.reach(tip)?;
            for case in payload_cases().filter(|c| c.tip == tip) {
                session.run(case).map_err(|e| format!("{}: {e}", case.name))?;
            }
        }
        walks.push(Walk {
            name: format!("payload.{}", start.name()),
            base,
            ops: session.asked,
        });
    }
    Ok((walks, left_out))
}

/// A node under a walk.
trait Node {
    fn ask(&mut self, op: &ChainOp) -> Result<Answer, String>;
}

impl Node for Process {
    fn ask(&mut self, op: &ChainOp) -> Result<Answer, String> {
        match map(op, SPORKS_ADMITTED) {
            Mapped::Rpc {
                method,
                params,
            } => Ok(dashd_answer(self.rpc().call(method, params)?)),
            other => Err(format!("{other:?} on a chain without a cut")),
        }
    }
}

impl Node for xcheck::Dashd<'_> {
    fn ask(&mut self, op: &ChainOp) -> Result<Answer, String> {
        self.run(op, &map(op, SPORKS_ADMITTED))
    }
}

/// dashd and rdashd, in this order.
struct Pair<N> {
    nodes: [N; 2],
    answers: Answers,
    ops: usize,
    /// Where they answered an op differently, or dashd and the session did.
    differ: Vec<String>,
}

impl<N: Node + Send> Pair<N> {
    fn new(nodes: [N; 2]) -> Pair<N> {
        Pair {
            nodes,
            answers: Answers::new(),
            ops: 0,
            differ: Vec::new(),
        }
    }

    /// `op` on both nodes: dashd's answer. `Err` where only one of them takes it, as no later op
    /// meets them on one chain, and for an error with no code, which is the test peer's.
    fn both(&mut self, op: &ChainOp, case: Option<&str>) -> Result<Answer, String> {
        let [dashd, rdashd] = &mut self.nodes;
        let (core, node) = std::thread::scope(|s| {
            let core = s.spawn(|| dashd.ask(op));
            let node = rdashd.ask(op);
            (core.join().unwrap_or_else(|_| Err("it panicked".into())), node)
        });
        let core = core.map_err(|e| format!("dashd: {e}"))?;
        let node = node.map_err(|e| format!("rdashd: {e}"))?;
        self.ops += 1;
        let kind = op_kind(op);
        if let Some(Err((None, fault))) = [&core, &node].into_iter().find(|a| no_code(a)) {
            return Err(format!("{kind}: {fault}"));
        }
        if !dashd_answers_equal(kind, Some(&core), Some(&node)) {
            let differ = format!("{kind}: dashd answers {core:?}, rdashd {node:?}");
            let taken = |a: &Answer| matches!(a, Ok(Value::Null));
            if taken(&core) != taken(&node) {
                return Err(differ);
            }
            self.differ.push(format!("{}: {differ}", case.unwrap_or("set-up")));
        } else if let (Some(call), Some(case)) = (call(op), case) {
            let given = self.answers.entry(call).or_default();
            given.entry(text(&core)).or_default().insert(case.to_owned());
        }
        Ok(core)
    }

    fn walk(&mut self, ops: &[Asked], way: Way) -> Result<(), String> {
        for (i, asked) in ops.iter().enumerate() {
            let at = |e| format!("op {i} ({}): {e}", asked.case.as_deref().unwrap_or("set-up"));
            let case = asked.case.as_deref();
            let [before, after] = way.calls(asked);
            for op in &before {
                let _ = self.both(op, case).map_err(at)?;
            }
            let core = self.both(&asked.op, case).map_err(at)?;
            let session = session_answer(&asked.answer);
            if way.keeps(asked) && !replies_equal(&map(&asked.op, SPORKS_ADMITTED), &session, &core)
            {
                self.differ.push(at(format!("the session answers {session:?}, dashd {core:?}")));
            }
            for op in &after {
                let _ = self.both(op, case).map_err(at)?;
            }
        }
        Ok(())
    }
}

/// An error no RPC gave.
fn no_code(answer: &Answer) -> bool {
    matches!(answer, Err((None, _)))
}

/// A refused block's proposal, its header and itself.
fn three_calls(asked: &Asked) -> Option<[ChainOp; 3]> {
    let ChainOp::Block(bytes) = &asked.op else {
        return None;
    };
    let header = bytes.get(..80)?.try_into().ok()?;
    refused(asked).then(|| {
        [ChainOp::Proposal(bytes.clone()), ChainOp::Header(header), ChainOp::Block(bytes.clone())]
    })
}

/// The call that asks `op`, one of the three.
fn call(op: &ChainOp) -> Option<&'static str> {
    match op {
        ChainOp::Block(_) => Some("submitblock"),
        ChainOp::Header(_) => Some("submitheader"),
        ChainOp::Proposal(_) => Some("proposal"),
        _ => None,
    }
}

/// An answer as the report has it: a string as it is, an error's code and message, each hash of a
/// message as `<hash>`.
fn text(answer: &Answer) -> String {
    match answer {
        Ok(Value::String(s)) => s.clone(),
        Ok(v) => v.to_string(),
        Err((code, message)) => {
            let words = message.split_inclusive(|c: char| !c.is_ascii_hexdigit()).map(|w| {
                let hash = w.trim_end_matches(|c: char| !c.is_ascii_hexdigit());
                match hash.len() {
                    64 => format!("<hash>{}", &w[64..]),
                    _ => w.to_owned(),
                }
            });
            format!("{}: {}", code.unwrap_or_default(), words.collect::<String>())
        }
    }
}

/// `walk` on new nodes in `dir`, [`Pair::walk`]'s way.
fn run_walk(
    walk: &Walk,
    way: Way,
    binaries: &[Binary; 2],
    bases: &BTreeMap<&'static str, [PathBuf; 2]>,
    dir: &Path,
) -> Result<(Answers, usize), String> {
    let dirs = NAMES.map(|name| dir.join(name));
    match &walk.base {
        Base::Cut {
            schedule,
            old,
        } => {
            let bases = &bases[schedule.name()];
            let start = |i: usize| {
                let (binary, name) = (&binaries[i], NAMES[i]);
                let node = xcheck::on_copy(binary, &bases[i], &dirs[i], *schedule, *old);
                let mut node = node.map_err(|e| format!("{name}: {e}"))?;
                match node.start().map_err(|e| format!("{name}: {e}"))? {
                    None => Ok(node),
                    Some(refused) => Err(format!("{name} refused the start: {refused:?}")),
                }
            };
            ran(Pair::new([start(0)?, start(1)?]), &walk.ops, way, |mut node| node.stop())
        }
        Base::Blocks {
            args,
            clock,
            blocks,
        } => {
            let start = |i: usize| {
                xcheck::private_dir(&dirs[i])?;
                let node = Process::start(&binaries[i].path, &dirs[i], args, *clock);
                node.map_err(|e| format!("{}: {e}", NAMES[i]))
            };
            let mut pair = Pair::new([start(0)?, start(1)?]);
            for (at, block) in (1..).zip(blocks) {
                let answer =
                    pair.both(block, None).map_err(|e| format!("the block at {at}: {e}"))?;
                if answer != Ok(Value::Null) {
                    return Err(format!("the block at {at}: {answer:?}"));
                }
            }
            ran(pair, &walk.ops, way, Process::stop)
        }
    }
}

/// `ops` on `pair`, then each node stopped by `stop`.
fn ran<N: Node + Send>(
    mut pair: Pair<N>,
    ops: &[Asked],
    way: Way,
    stop: impl Fn(N) -> Result<(), String>,
) -> Result<(Answers, usize), String> {
    let walked = pair.walk(ops, way);
    let mut differ = pair.differ;
    differ.extend(walked.err());
    let stopped = pair
        .nodes
        .into_iter()
        .zip(NAMES)
        .try_for_each(|(node, name)| stop(node).map_err(|e| format!("{name}'s stop: {e}")));
    differ.extend(stopped.err());
    match differ.is_empty() {
        true => Ok((pair.answers, pair.ops)),
        false => Err(differ.join("\n  ")),
    }
}

const NAMES: [&str; 2] = ["dashd", "rdashd"];

/// `walks` on `dashd` and `rdashd`, each its ways, their datadirs in `dir`, where a walk that
/// missed keeps its own.
pub fn run(dashd: &Dashd, rdashd: &Path, walks: &[Walk], dir: &Path) -> Result<Outcome, String> {
    let dir = &private_dir(dir, "mining")?;
    let binaries = &[Binary::new(&dashd.binary, Kind::Stock)?, Binary::new(rdashd, Kind::Stock)?];
    let cuts: BTreeMap<_, _> = walks
        .iter()
        .filter_map(|w| match w.base {
            Base::Cut {
                schedule,
                ..
            } => Some((schedule.name(), schedule)),
            Base::Blocks {
                ..
            } => None,
        })
        .collect();
    let bases = &std::thread::scope(|s| {
        let built: Vec<_> = cuts
            .iter()
            .map(|(&cut, &schedule)| {
                let one = |i: usize| {
                    let base = dir.join(format!("{cut}-{}", NAMES[i]));
                    s.spawn(move || {
                        let built = xcheck::build_base(&binaries[i], &base, schedule);
                        built
                            .map(|(planes, _)| (base, planes))
                            .map_err(|e| format!("{cut}, {}: {e}", NAMES[i]))
                    })
                };
                (cut, [one(0), one(1)])
            })
            .collect();
        built
            .into_iter()
            .map(|(cut, [core, node])| {
                let core = core.join().map_err(|_| "a base panicked")??;
                let node = node.join().map_err(|_| "a base panicked")??;
                match core.1 == node.1 {
                    true => Ok((cut, [core.0, node.0])),
                    false => {
                        Err(format!("{cut}: dashd's base {:?}, rdashd's {:?}", core.1, node.1))
                    }
                }
            })
            .collect::<Result<BTreeMap<_, _>, String>>()
    })?;
    let queue: Mutex<VecDeque<_>> =
        Mutex::new(walks.iter().flat_map(|w| w.ways().iter().map(move |&way| (w, way))).collect());
    let outcome = Mutex::new(Outcome::default());
    std::thread::scope(|s| {
        for worker in 0..PAIRS {
            let (queue, outcome) = (&queue, &outcome);
            s.spawn(move || {
                for n in 0.. {
                    let next = queue.lock().expect("the queue").pop_front();
                    let Some((walk, way)) = next else {
                        break;
                    };
                    let work = private_dir(dir, &format!("{worker}.{n}"));
                    let ran = work.and_then(|work| {
                        let ran = run_walk(walk, way, binaries, bases, &work)?;
                        std::fs::remove_dir_all(&work)
                            .map_err(|e| format!("{}: {e}", work.display()))?;
                        Ok(ran)
                    });
                    let name = format!("{} ({}, {worker}.{n})", walk.name, way.name());
                    outcome.lock().expect("the outcome").take(&name, ran);
                }
            });
        }
    });
    let mut outcome = outcome.into_inner().expect("the outcome");
    outcome.missed.sort();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(op: ChainOp, answer: Value) -> Asked {
        Asked {
            op,
            answer: Ok(answer),
            case: None,
        }
    }

    #[test]
    fn a_refused_block_is_asked_of_all_three_calls() {
        let block = vec![7; 200];
        let calls = three_calls(&asked(ChainOp::Block(block.clone()), json!("high-hash")));
        let calls = calls.expect("a refused block");
        assert_eq!(
            calls.each_ref().map(call),
            [Some("proposal"), Some("submitheader"), Some("submitblock"),]
        );
        assert!(matches!(&calls[1], ChainOp::Header(h) if h[..] == block[..80]));
        for other in [
            asked(ChainOp::Block(block.clone()), Value::Null),
            asked(ChainOp::Proposal(block), json!("high-hash")),
        ] {
            assert!(three_calls(&other).is_none());
        }
    }

    #[test]
    fn an_answer_s_text_has_no_hash() {
        let hash = "00ff".repeat(16);
        for (answer, want) in [
            (Ok(Value::Null), "null"),
            (Ok(json!("bad-cb-amount")), "bad-cb-amount"),
            (
                Err((Some(-25), format!("Must submit previous header ({hash}) first"))),
                "-25: Must submit previous header (<hash>) first",
            ),
            (Err((Some(-22), "Block decode failed".to_owned())), "-22: Block decode failed"),
        ] {
            assert_eq!(text(&answer), want);
        }
    }

    struct Fixed(Vec<Answer>);

    impl Node for Fixed {
        fn ask(&mut self, _: &ChainOp) -> Result<Answer, String> {
            Ok(self.0.remove(0))
        }
    }

    fn pair(dashd: &[&str], rdashd: &[&str]) -> Pair<Fixed> {
        let node = |answers: &[&str]| Fixed(answers.iter().map(|a| Ok(json!(a))).collect());
        Pair::new([node(dashd), node(rdashd)])
    }

    /// Each op the nodes answer differently, and as it was also where dashd and the session do.
    #[test]
    fn a_walk_keeps_each_difference() {
        let ops = [asked(ChainOp::Block(vec![7; 200]), json!("a"))];
        let differ = |dashd: &[&str], rdashd: &[&str], way| {
            let mut pair = pair(dashd, rdashd);
            pair.walk(&ops, way).expect("neither takes the block");
            (pair.ops, pair.differ)
        };
        assert_eq!(differ(&["a"], &["a"], Way::Plain), (1, vec![]));
        let (_, parted) = differ(&["a"], &["b"], Way::Plain);
        assert!(matches!(&parted[..], [d] if d.contains("rdashd")), "{parted:?}");
        let (_, other) = differ(&["b"], &["b"], Way::Plain);
        assert!(matches!(&other[..], [d] if d.contains("the session")), "{other:?}");
        let six = ["p", "h", "a", "p", "h", "d"];
        assert_eq!(differ(&six, &six, Way::HeaderFirst), (6, vec![]));
        let (ops, last) = differ(&six, &["p", "h", "a", "p", "h", "e"], Way::HeaderFirst);
        assert_eq!((ops, last.len()), (6, 1), "{last:?}");
        let parted = ["p", "h", "b", "p", "h", "d"];
        let (_, other) = differ(&parted, &parted, Way::HeaderFirst);
        assert!(matches!(&other[..], [d] if d.contains("the session")), "{other:?}");
        let five = ["a", "a", "p", "h", "d"];
        assert_eq!(differ(&five, &five, Way::BlockFirst), (5, vec![]));
    }

    /// In the two new orders a header or a proposal the session refused may answer otherwise, and
    /// no other op may.
    #[test]
    fn only_a_refused_header_or_proposal_may_leave_the_session() {
        let bytes = vec![7; 200];
        let header = ChainOp::Header(bytes[..80].try_into().expect("80 bytes"));
        let differs = |op: &ChainOp, answer: Value, way| {
            let mut pair = pair(&["b"; 6], &["b"; 6]);
            pair.walk(&[asked(op.clone(), answer)], way).expect("the nodes agree");
            !pair.differ.is_empty()
        };
        for op in [header, ChainOp::Proposal(bytes.clone())] {
            assert!(differs(&op, json!("a"), Way::Plain));
            for way in [Way::HeaderFirst, Way::BlockFirst] {
                assert!(!differs(&op, json!("a"), way), "{way:?}");
                assert!(differs(&op, Value::Null, way), "{way:?}");
            }
        }
        for way in [Way::Plain, Way::HeaderFirst, Way::BlockFirst] {
            assert!(differs(&ChainOp::Block(bytes.clone()), json!("a"), way), "{way:?}");
        }
    }

    /// A walk ends where one node takes a block the other refuses.
    #[test]
    fn a_walk_ends_where_one_node_takes_a_block() {
        let ops = [asked(ChainOp::Block(vec![7; 200]), json!("a"))];
        let mut nodes = pair(&["a"], &[]);
        nodes.nodes[1].0.push(Ok(Value::Null));
        assert!(nodes.walk(&ops, Way::Plain).is_err());
    }

    /// The test peer's fault is no answer, though both nodes give it.
    #[test]
    fn a_fault_on_both_nodes_ends_the_walk() {
        let fault = || Fixed(vec![Err((None, "no peer".to_owned()))]);
        let ops = [asked(ChainOp::Block(vec![7; 200]), json!("a"))];
        assert!(Pair::new([fault(), fault()]).walk(&ops, Way::Plain).is_err());
    }
}
