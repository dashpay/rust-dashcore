//! What a peer's score becomes by the result class of what it sent (PLAN M5's plane
//! `peer-penalty`), for a live dashd and a live rdashd ([`crate::l3::penalty`]).
//!
//! A [`Row`] is a pair of Core's: an entry, which is a way into `MaybePunishNodeForBlock`,
//! `MaybePunishNodeForTx` or `Misbehaving`, and the result class or the call's own message there.
//! Its [`Script`] is what one peer sends, each message once, and what another sends as the control:
//! the same messages with nothing wrong in them, which score nothing. No case has a ChainLock or an
//! InstantSend lock. The [`groups`] are
//!
//! - `blocks`: whole blocks, compact blocks and headers on a regtest chain of plain blocks;
//! - `txs`: transactions, and blocks of the payload table, on the mempool cases' chain;
//! - `checkpoint`: testnet, whose first checkpoint is at 255: its headers up to there, then a block
//!   at height 1 that forks off below it. The control of the whole block is testnet's genesis, which
//!   a node has and skips;
//! - `devnet`: a block on the genesis of a devnet that is not the devnet's own block 1.
//!
//! `census/peer-penalties.json` lists the rows for `l3-census.py`.

use std::vec;

use dash_consensus::primitives::{core_serialize, decode_block, decode_header, write_compact_size};
use dash_consensus::{Block, Header, Tx};
use dash_p2p_core::Headers2;
use dash_types::codec::BaseCodec;
use dashcore::Network;
use dashd_p2p::processing::compact::CompactBlock;
use serde_json::{Value, json};

use super::build::{
    self, BlockPlan, Built, GENESIS_TIME, Input, Lock, MAX_FUTURE, REGTEST_BITS, SPACING, TxPlan,
    VERSION_BITS_TOP, coinbase,
};
use super::core::plain_blocks;
use super::payload_rejects::penalty;
use super::world::Coin;
use super::xcheck::peer::AGENT;
use crate::l3::devnet;

/// The tip of the plain chain.
const PLAIN: u32 = 300;
/// What a spend of the plain chain pays.
const FEE: i64 = 1_000;
/// The nonce of every compact block.
const COMPACT_NONCE: u64 = 7;
/// A hash no block has.
const UNKNOWN: [u8; 32] = [0xee; 32];
/// `MAX_BLOCKS_TO_ANNOUNCE` and `MAX_UNCONNECTING_HEADERS`.
const ANNOUNCED: usize = 8;
/// `MAX_BLOCKS_IN_TRANSIT_PER_PEER`.
const IN_TRANSIT: usize = 16;
const UNCONNECTING: usize = 10;
/// Core's recorded testnet headers: two of a fork, then the chain's own from height 1 to 255.
const TESTNET_HEADERS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-vectors/core/0364ed626ec2/test/functional/data/blockheader_testnet3.hex"
));
const TESTNET_BITS: u32 = 0x1e0f_ffff;
/// The first nonce with which [`testnet_fork`] meets [`TESTNET_BITS`].
const TESTNET_NONCE: u32 = 50_683;

/// One pair a case shows.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// The way into the score: a message, or a step of one.
    pub entry: &'static str,
    /// The result class, or the message of the `Misbehaving` call as Core's source has it.
    pub what: &'static str,
    /// What sets it apart from another row of the pair.
    pub note: Option<&'static str>,
    /// Whether the node opened the connection.
    pub outbound: bool,
    /// The peer's score after the last message; every earlier one leaves it at 0.
    pub score: i64,
    /// The message the score is logged with.
    pub text: &'static str,
    /// What each node's log says of the reject, which shows its class.
    pub reason: &'static str,
}

pub(super) const fn row(
    entry: &'static str,
    what: &'static str,
    score: i64,
    text: &'static str,
    reason: &'static str,
) -> Row {
    Row {
        entry,
        what,
        note: None,
        outbound: false,
        score,
        text,
        reason,
    }
}

impl Row {
    pub(super) const fn noted(self, note: &'static str) -> Row {
        Row {
            note: Some(note),
            ..self
        }
    }

    const fn outbound(self) -> Row {
        Row {
            outbound: true,
            ..self
        }
    }

    pub fn peer(&self) -> &'static str {
        if self.outbound {
            "outbound"
        } else {
            "inbound"
        }
    }

    pub fn name(&self) -> String {
        let peer = self.outbound.then(|| self.peer());
        let rest: String = [peer, self.note].iter().flatten().map(|s| format!(", {s}")).collect();
        format!("{}: {}{rest}", self.entry, self.what)
    }
}

/// The [`Message::command`] of a block given to the node by RPC between two messages.
pub const SUBMIT: &str = "submitblock";

/// One message to a node.
#[derive(Clone, Debug)]
pub struct Message {
    pub command: &'static str,
    pub payload: Vec<u8>,
    /// The node's answer the next message waits for.
    pub reply: Option<&'static str>,
}

/// What two peers send, one after the other.
#[derive(Clone, Debug)]
pub struct Script {
    pub messages: Vec<Message>,
    /// Empty for the node's own block at [`Group::own`], as the entry takes it.
    pub control: Vec<Message>,
}

#[derive(Clone, Debug)]
pub struct Try {
    pub row: &'static Row,
    pub script: Script,
}

/// The cases one pair of nodes takes, in order.
pub struct Group {
    pub name: &'static str,
    pub network: Network,
    /// What the peer calls itself.
    pub agent: &'static str,
    pub args: Vec<String>,
    pub mocktime: i64,
    /// The blocks both nodes get first, from height 1.
    pub blocks: Vec<Vec<u8>>,
    /// What a peer sends both nodes after them.
    pub first: Vec<Message>,
    /// The height of a block both nodes make themselves.
    pub own: u32,
    pub tries: Vec<Try>,
}

impl Group {
    pub(super) fn regtest(name: &'static str) -> Group {
        Group {
            name,
            network: Network::Regtest,
            agent: AGENT,
            args: Vec::new(),
            mocktime: 0,
            blocks: Vec::new(),
            first: Vec::new(),
            own: 0,
            tries: Vec::new(),
        }
    }
}

fn compact_size(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact_size(n as u64, &mut out);
    out
}

fn decoded(bytes: &[u8]) -> Result<Block, String> {
    let block = decode_block(&mut &bytes[..]).map_err(|e| format!("a block: {e:?}"))?;
    Ok(block.into_value())
}

impl Message {
    pub(super) fn new(command: &'static str, payload: Vec<u8>) -> Message {
        Message {
            command,
            payload,
            reply: None,
        }
    }

    fn headers(command: &'static str, headers: &[[u8; 80]]) -> Result<Message, String> {
        let mut out = compact_size(headers.len());
        if command != "headers2" {
            headers.iter().for_each(|h| out.extend(h.iter().chain(&[0])));
            return Ok(Message::new(command, out));
        }
        let decode = |h: &[u8; 80]| decode_header(&mut &h[..]).map(|h| h.into_value());
        let headers: Result<Vec<Header>, _> = headers.iter().map(decode).collect();
        let headers = headers.map_err(|e| format!("{e:?}"))?;
        // The encoding leaves out a previous hash, so a header that follows no other starts anew.
        for run in headers.chunk_by(|a, b| b.prev_hash() == a.hash()) {
            let raw: Vec<_> = run.iter().map(|h| *h.raw()).collect();
            let mut encoded = Vec::new();
            Headers2::reply(&raw).encode(&mut encoded);
            out.extend(&encoded[compact_size(run.len()).len()..]);
        }
        Ok(Message::new(command, out))
    }

    /// `block` with its coinbase, and a short ID for each other transaction.
    fn compact(block: &[u8]) -> Result<Message, String> {
        let compact = CompactBlock::from_block(&decoded(block)?, COMPACT_NONCE);
        Ok(Message::new("cmpctblock", compact.wire_bytes()))
    }

    fn block_txn(hash: &[u8; 32], txs: &[Vec<u8>]) -> Message {
        let payload = [&hash[..], &compact_size(txs.len()), &txs.concat()].concat();
        Message::new("blocktxn", payload)
    }

    /// `block` as a compact block, then the transactions the node asks for: all but the coinbase.
    fn compact_and_rest(block: &[u8]) -> Result<Vec<Message>, String> {
        let whole = decoded(block)?;
        let rest: Vec<Vec<u8>> =
            whole.txs().iter().skip(1).map(|tx| core_serialize::<Tx>(tx)).collect();
        let mut messages = vec![Message::compact(block)?];
        if !rest.is_empty() {
            messages[0].reply = Some("getblocktxn");
            messages.push(Message::block_txn(whole.hash().as_bytes(), &rest));
        }
        Ok(messages)
    }

    /// The serialized `block` as `entry` takes it.
    pub fn of(entry: &'static str, block: &[u8]) -> Result<Vec<Message>, String> {
        match entry {
            "block" => Ok(vec![Message::new("block", block.to_vec())]),
            "headers" | "headers2" => {
                let header = block.first_chunk().ok_or("a block without a header")?;
                Ok(vec![Message::headers(entry, &[*header])?])
            }
            _ => Message::compact_and_rest(block),
        }
    }
}

/// The plain chain a group's blocks extend.
struct Plain {
    tip: ([u8; 32], u32, u32),
    /// Coins of the chain nothing has spent.
    coins: vec::IntoIter<Coin>,
    /// A block both nodes have marked invalid.
    bad: Option<Built>,
    tag: u64,
    clock: i64,
}

type Build = fn(&mut Plain, &'static str) -> Result<Script, String>;

/// Messages of a block's hash, the transaction it lacks and another.
type Answers = fn(&[u8; 32], Vec<u8>, Vec<u8>) -> Vec<Message>;

const IN_HEADERS: &str = "invalid header received";
const IN_COMPACT: &str = "invalid header via cmpctblock";
const MARKED: &str = "is marked invalid";
const ON_INVALID: &str = "has prev block invalid";
const HB: &str = "cmpctblock header";
/// A compact block the node does not ask its sender about, and fills by itself.
const BODY: &str = "cmpctblock body";
const WHOLE: &str = "nothing asked for";
const GAP: &str = "non-continuous headers sequence";
const COUNTED: &str = "%d non-connecting headers";

/// The rows on the plain chain. The first makes the block the later ones know as invalid.
const BLOCKS: &[(Row, Build)] = &[
    (row("block", "BLOCK_CONSENSUS", 100, "", "bad-cb-height"), |c, entry| {
        let bad = c.bad_height();
        c.bad = Some(bad.clone());
        c.sent(entry, &bad)
    }),
    (row("block", "BLOCK_CACHED_INVALID", 0, "", MARKED), known),
    (row("block", "BLOCK_CACHED_INVALID", 100, "", MARKED).outbound(), known),
    (row("block", "BLOCK_INVALID_HEADER", 100, "", "bad-diffbits"), bits),
    (row("block", "BLOCK_INVALID_PREV", 100, "", ON_INVALID), on_invalid),
    (row("block", "BLOCK_MISSING_PREV", 10, "", "prev-blk-not-found"), |c, entry| {
        let block = c.block(&[], 0, |b| b.prev = UNKNOWN);
        c.sent(entry, &block)
    }),
    (row("block", "BLOCK_TIME_FUTURE", 0, "", "time-too-new"), future),
    (row("block", "BLOCK_RESULT_UNSET", 0, "", "bad-cb-amount"), overpaid),
    (row("block", "mutated block", 100, "mutated block", "bad-txnmrklroot"), |c, entry| {
        let block = c.block(&[], 0, |b| b.merkle_override = Some(UNKNOWN));
        c.sent(entry, &block)
    }),
    (row(HB, "BLOCK_CACHED_INVALID", 0, IN_COMPACT, MARKED), known),
    (row(HB, "BLOCK_INVALID_HEADER", 100, IN_COMPACT, "bad-diffbits"), bits),
    (row(HB, "BLOCK_INVALID_PREV", 100, IN_COMPACT, ON_INVALID), on_invalid),
    (row(HB, "BLOCK_TIME_FUTURE", 0, IN_COMPACT, "time-too-new"), future),
    (row(BODY, "BLOCK_CONSENSUS", 0, "", "bad-cb-height"), |c, _| {
        let block = c.bad_height();
        c.after_the_most(&block)
    }),
    (row(BODY, "BLOCK_RESULT_UNSET", 0, "", "bad-cb-amount"), |c, _| {
        let block = c.block(&[], 1, |_| {});
        c.after_the_most(&block)
    }),
    (row("blocktxn", "BLOCK_CONSENSUS", 0, "", "bad-cb-height").noted(WHOLE), |c, entry| {
        let block = c.bad_height();
        c.sent(entry, &block)
    }),
    (row("blocktxn", "BLOCK_RESULT_UNSET", 0, "", "bad-cb-amount").noted(WHOLE), overpaid),
    (row("blocktxn", "BLOCK_CONSENSUS", 0, "", "bad-txns-in-belowout"), |c, entry| {
        let mut tx = c.spend()?;
        tx.outputs[0].0 += FEE + 1;
        let block = c.block(&[tx], 0, |_| {});
        c.sent(entry, &block)
    }),
    (row("blocktxn", "BLOCK_RESULT_UNSET", 0, "", "bad-cb-amount"), |c, entry| {
        let tx = c.spend()?;
        let block = c.block(&[tx], 1, |_| {});
        c.sent(entry, &block)
    }),
    (row("blocktxn", "BLOCK_CACHED_INVALID", 0, "", MARKED), |c, entry| {
        let (bad, good) = (c.spend()?, c.spend()?);
        let bad = c.block(&[bad], 1, |_| {});
        let good = c.block(&[good], 0, |_| {});
        c.extend(&good);
        // The node judges the block by RPC while it waits for the transactions.
        let between = |block: &Built| {
            let mut messages = Message::of(entry, &block.bytes)?;
            messages.insert(1, Message::new(SUBMIT, block.bytes.clone()));
            Ok::<_, String>(messages)
        };
        Ok(Script {
            messages: between(&bad)?,
            control: between(&good)?,
        })
    }),
    (row("cmpctblock", "invalid compact block", 100, "invalid compact block", ""), |c, _| {
        let block = c.block(&[], 0, |_| {});
        let empty = [&block.header[..], &COMPACT_NONCE.to_le_bytes(), &[0, 0]].concat();
        let message = Message::new("cmpctblock", empty);
        Ok(Script {
            messages: vec![message],
            control: Message::of("cmpctblock", &c.next().bytes)?,
        })
    }),
    (row("blocktxn", UNMATCHED, 100, UNMATCHED, ""), |c, _| {
        c.blocktxn(|hash, _, _| vec![Message::block_txn(hash, &[])])
    }),
    (row("blocktxn", TWICE, 100, TWICE, ""), |c, _| {
        c.blocktxn(|hash, tx, other| {
            let mut wrong = Message::block_txn(hash, &[other]);
            wrong.reply = Some("getdata");
            vec![wrong, Message::block_txn(hash, &[tx])]
        })
    }),
    (row("getblocktxn", OUTSIDE, 100, OUTSIDE, ""), |c, _| {
        let tip = c.next();
        let asking = |index| Message::new("getblocktxn", [&tip.hash[..], &[1, index]].concat());
        let mut known = asking(0);
        known.reply = Some("blocktxn");
        Ok(Script {
            messages: vec![Message::new("block", tip.bytes.clone()), asking(1)],
            control: vec![known],
        })
    }),
    (row("headers", "BLOCK_CACHED_INVALID", 0, IN_HEADERS, MARKED), known),
    (row("headers", "BLOCK_CACHED_INVALID", 100, IN_HEADERS, MARKED).outbound(), known),
    (row("headers", "BLOCK_INVALID_HEADER", 100, IN_HEADERS, "bad-diffbits"), bits),
    (row("headers", "BLOCK_INVALID_PREV", 100, IN_HEADERS, ON_INVALID), on_invalid),
    (row("headers", "BLOCK_TIME_FUTURE", 0, IN_HEADERS, "time-too-new"), future),
    (row("headers", COUNTED, 20, "10 non-connecting headers", ""), counted),
    (row("headers", IN_HEADERS, 10, IN_HEADERS, ""), unconnected),
    (row("headers", GAP, 20, GAP, ""), gap),
    (row("headers2", "BLOCK_CACHED_INVALID", 0, IN_HEADERS, MARKED), known),
    (row("headers2", "BLOCK_CACHED_INVALID", 100, IN_HEADERS, MARKED).outbound(), known),
    (row("headers2", "BLOCK_INVALID_HEADER", 100, IN_HEADERS, "bad-diffbits"), bits),
    (row("headers2", "BLOCK_INVALID_PREV", 100, IN_HEADERS, ON_INVALID), on_invalid),
    (row("headers2", "BLOCK_TIME_FUTURE", 0, IN_HEADERS, "time-too-new"), future),
    (row("headers2", COUNTED, 20, "10 non-connecting headers", ""), counted),
    (row("headers2", IN_HEADERS, 10, IN_HEADERS, ""), unconnected),
    (row("headers2", GAP, 20, GAP, ""), gap),
];

const UNMATCHED: &str = "invalid compact block/non-matching block transactions";
const TWICE: &str = "previous compact block reconstruction attempt failed";
const OUTSIDE: &str = "getblocktxn with out-of-bounds tx indices";
const FORK: &str = "bad-fork-prior-to-checkpoint";
const DEVNET_GENESIS: &str = "devnet-genesis";

const CHECKPOINT: &[Row] = &[
    row("block", "BLOCK_CHECKPOINT", 100, "", FORK),
    row(HB, "BLOCK_CHECKPOINT", 100, IN_COMPACT, FORK),
    row("headers", "BLOCK_CHECKPOINT", 100, IN_HEADERS, FORK),
    row("headers2", "BLOCK_CHECKPOINT", 100, IN_HEADERS, FORK),
];

const DEVNET: &[Row] = &[
    row(HB, "BLOCK_CONSENSUS", 0, IN_COMPACT, DEVNET_GENESIS),
    row("headers", "BLOCK_CONSENSUS", 100, IN_HEADERS, DEVNET_GENESIS),
    row("headers2", "BLOCK_CONSENSUS", 100, IN_HEADERS, DEVNET_GENESIS),
];

/// The block both nodes know as invalid.
fn known(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let bad = c.bad.clone().ok_or("no block is invalid yet")?;
    c.sent(entry, &bad)
}

fn bits(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let block = c.block(&[], 0, |b| b.bits = REGTEST_BITS - 1);
    c.sent(entry, &block)
}

fn on_invalid(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let prev = c.bad.as_ref().ok_or("no block is invalid yet")?.hash;
    let block = c.block(&[], 0, |b| b.prev = prev);
    c.sent(entry, &block)
}

fn future(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let time = u32::try_from(c.clock + MAX_FUTURE + 1).map_err(|e| e.to_string())?;
    let block = c.block(&[], 0, |b| b.time = time);
    c.sent(entry, &block)
}

fn overpaid(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let block = c.block(&[], 1, |_| {});
    c.sent(entry, &block)
}

/// Headers of which none connects, one to a message.
fn counted(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let one = |c: &mut Plain, prev: Option<[u8; 32]>| {
        let block = c.block(&[], 0, |b| b.prev = prev.unwrap_or(b.prev));
        Message::headers(entry, &[block.header])
    };
    let unknown = (0..UNCONNECTING).map(|i| [0xe0 + i as u8; 32]);
    Ok(Script {
        messages: unknown.map(|prev| one(c, Some(prev))).collect::<Result<_, _>>()?,
        control: (0..UNCONNECTING).map(|_| one(c, None)).collect::<Result<_, _>>()?,
    })
}

/// One message of more headers than an announcement has, in a row on a block the node lacks.
fn unconnected(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let sent = |c: &Plain, from| Message::headers(entry, &c.run(from, ANNOUNCED + 1));
    Ok(Script {
        messages: vec![sent(c, UNKNOWN)?],
        control: vec![sent(c, c.tip.0)?],
    })
}

/// Three headers in a row, the one in the middle left out.
fn gap(c: &mut Plain, entry: &'static str) -> Result<Script, String> {
    let run = c.run(c.tip.0, 3);
    Ok(Script {
        messages: vec![Message::headers(entry, &[run[0], run[2]])?],
        control: vec![Message::headers(entry, &run)?],
    })
}

impl Plain {
    /// A block on the tip with `txs`, its coinbase paying `over` more than it may, after `edit`.
    fn block(&mut self, txs: &[TxPlan], over: i64, edit: impl FnOnce(&mut BlockPlan)) -> Built {
        let (prev, height, time) = self.tip;
        self.tag += 1;
        let fees = FEE * txs.len() as i64;
        let reward = build::subsidy(height + 1) + fees + over;
        let mut plan = BlockPlan {
            prev,
            version: VERSION_BITS_TOP,
            time: time + SPACING,
            bits: REGTEST_BITS,
            txs: vec![coinbase(height + 1, reward, self.tag)],
            merkle_override: None,
        };
        plan.txs.extend_from_slice(txs);
        edit(&mut plan);
        plan.build()
    }

    fn bad_height(&mut self) -> Built {
        let (height, tag) = (self.tip.1, self.tag);
        self.block(&[], 0, |b| b.txs = vec![coinbase(height, build::subsidy(height), tag)])
    }

    /// A valid block, which becomes the tip.
    fn next(&mut self) -> Built {
        let block = self.block(&[], 0, |_| {});
        self.extend(&block);
        block
    }

    fn extend(&mut self, block: &Built) {
        self.tip = (block.hash, self.tip.1 + 1, self.tip.2 + SPACING);
    }

    /// `n` headers in a row on `prev`.
    fn run(&self, mut prev: [u8; 32], n: usize) -> Vec<[u8; 80]> {
        let mut time = self.tip.2;
        let mut one = || {
            time += SPACING;
            let plan = BlockPlan {
                prev,
                version: VERSION_BITS_TOP,
                time,
                bits: REGTEST_BITS,
                txs: vec![coinbase(1, 0, 0)],
                merkle_override: None,
            };
            let built = plan.build();
            prev = built.hash;
            built.header
        };
        (0..n).map(|_| one()).collect()
    }

    fn spend(&mut self) -> Result<TxPlan, String> {
        let coin = self.coins.next().ok_or("the chain's coins are spent")?;
        let input = Input::new(coin.outpoint, Vec::new());
        Ok(TxPlan::simple(vec![input], vec![(coin.value - FEE, Lock::True.script_pubkey())]))
    }

    /// `block` at `entry`, and a valid one as the control.
    fn sent(&mut self, entry: &'static str, block: &Built) -> Result<Script, String> {
        let valid = match entry {
            "headers" | "headers2" => self.block(&[], 0, |_| {}),
            _ => self.next(),
        };
        Ok(Script {
            messages: Message::of(entry, &block.bytes)?,
            control: Message::of(entry, &valid.bytes)?,
        })
    }

    /// `block`, or a valid one as the control, as a compact block with nothing to ask for, after as
    /// many others, all valid, as a node asks one peer for at a time.
    fn after_the_most(&mut self, block: &Built) -> Result<Script, String> {
        let tx = self.spend()?;
        let mut messages = Vec::new();
        for _ in 0..IN_TRANSIT {
            let asked = self.block(std::slice::from_ref(&tx), 0, |_| {});
            let first = Message::compact_and_rest(&asked.bytes)?.into_iter().next();
            messages.push(first.ok_or("no compact block")?);
        }
        let mut control = messages.clone();
        messages.push(Message::compact(&block.bytes)?);
        control.push(Message::compact(&self.next().bytes)?);
        Ok(Script {
            messages,
            control,
        })
    }

    /// A compact block with one transaction to ask for, then `answers`.
    fn blocktxn(&mut self, answers: Answers) -> Result<Script, String> {
        let (tx, other) = (self.spend()?, self.spend()?);
        let block = self.block(std::slice::from_ref(&tx), 0, |_| {});
        let raw = |tx: &TxPlan| core_serialize(&*tx.tx());
        let mut messages = Message::compact_and_rest(&block.bytes)?;
        messages.truncate(1);
        messages.extend(answers(&block.hash, raw(&tx), raw(&other)));
        let valid = self.block(&[other], 0, |_| {});
        self.extend(&valid);
        Ok(Script {
            messages,
            control: Message::compact_and_rest(&valid.bytes)?,
        })
    }
}

fn blocks_group() -> Result<Group, String> {
    let chain = plain_blocks(PLAIN);
    let tip = chain.last().ok_or("no chain")?;
    let coins: Vec<Coin> =
        chain.iter().flat_map(|b| &b.creates).filter(|c| !c.coinbase).copied().collect();
    let mut plain = Plain {
        tip: (tip.hash, tip.height, tip.time),
        coins: coins.into_iter(),
        bad: None,
        tag: 1 << 32,
        clock: i64::from(tip.time + SPACING),
    };
    let mut tries = Vec::new();
    for (row, build) in BLOCKS {
        let script = build(&mut plain, row.entry).map_err(|e| format!("{}: {e}", row.name()))?;
        tries.push(Try {
            row,
            script,
        });
    }
    Ok(Group {
        mocktime: plain.clock,
        blocks: chain.into_iter().filter_map(|b| Some(b.built?.bytes)).collect(),
        tries,
        ..Group::regtest("blocks")
    })
}

/// Testnet's recorded headers up to its first checkpoint.
fn testnet_headers() -> Result<Vec<[u8; 80]>, String> {
    let lines = TESTNET_HEADERS.lines().filter(|l| !l.starts_with("fork:"));
    lines
        .map(|line| {
            let hex = line.get(..160).ok_or("a short header")?;
            let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16);
            let mut header = [0; 80];
            for (i, b) in header.iter_mut().enumerate() {
                *b = byte(i).map_err(|e| e.to_string())?;
            }
            Ok(header)
        })
        .collect()
}

/// A block at testnet's height 1, beside the chain's own.
fn testnet_fork(first: &[u8; 80], nonce: u32) -> Result<Built, String> {
    let header = decode_header(&mut &first[..]).map_err(|e| format!("{e:?}"))?.into_value();
    let plan = BlockPlan {
        prev: *header.raw().prev_hash().as_bytes(),
        version: VERSION_BITS_TOP,
        time: header.raw().time(),
        bits: TESTNET_BITS,
        txs: vec![coinbase(1, 0, 0)],
        merkle_override: None,
    };
    let mut built = plan.finish(false)?;
    built.bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
    built.header.copy_from_slice(&built.bytes[..80]);
    built.hash = *decoded(&built.bytes)?.hash().as_bytes();
    Ok(built)
}

fn checkpoint_group() -> Result<Group, String> {
    let headers = testnet_headers()?;
    let fork = testnet_fork(&headers[0], TESTNET_NONCE)?;
    let last = headers.last().ok_or("no headers")?;
    let tries = CHECKPOINT.iter().map(|row| {
        // The chain's own headers. dashd reads no further than the header of the compact one.
        let control = match row.entry {
            "headers" | "headers2" => vec![Message::headers(row.entry, &headers)?],
            HB => {
                let short_id = [&COMPACT_NONCE.to_le_bytes()[..], &[1], &[0; 6], &[0]].concat();
                vec![Message::new("cmpctblock", [&last[..], &short_id].concat())]
            }
            _ => vec![],
        };
        Ok(Try {
            row,
            script: Script {
                messages: Message::of(row.entry, &fork.bytes)?,
                control,
            },
        })
    });
    let tries = tries.collect::<Result<_, String>>()?;
    let time = decode_header(&mut &last[..]).map_err(|e| format!("{e:?}"))?.into_value();
    Ok(Group {
        network: Network::Testnet,
        args: vec!["-testnet".to_owned()],
        mocktime: i64::from(time.raw().time() + SPACING),
        first: vec![Message::headers("headers", &headers)?],
        tries,
        ..Group::regtest("checkpoint")
    })
}

fn devnet_group() -> Result<Group, String> {
    let plan = BlockPlan {
        prev: build::genesis_hash(),
        version: VERSION_BITS_TOP,
        time: GENESIS_TIME + SPACING,
        bits: REGTEST_BITS,
        txs: vec![coinbase(1, 0, 0)],
        merkle_override: None,
    };
    let block = plan.build();
    let tries = DEVNET.iter().map(|row| {
        Ok(Try {
            row,
            script: Script {
                messages: Message::of(row.entry, &block.bytes)?,
                control: vec![],
            },
        })
    });
    Ok(Group {
        network: Network::Devnet,
        // A devnet's peers must name it.
        agent: "/rdash-xcheck-peer:0.1(devnet.devnet-l3)/",
        args: devnet::ARGS.map(str::to_owned).to_vec(),
        mocktime: i64::from(GENESIS_TIME + 2 * SPACING),
        own: 1,
        tries: tries.collect::<Result<_, String>>()?,
        ..Group::regtest("devnet")
    })
}

/// Every group's cases, built side by side.
pub fn groups() -> Result<Vec<Group>, String> {
    const BUILDS: [fn() -> Result<Group, String>; 4] =
        [blocks_group, penalty::group, checkpoint_group, devnet_group];
    std::thread::scope(|s| {
        let built = BUILDS.map(|build| s.spawn(build));
        built.into_iter().map(|b| b.join().map_err(|_| "a group panicked")?).collect()
    })
}

/// Every row, in the order of [`groups`].
pub fn rows() -> impl Iterator<Item = &'static Row> {
    let blocks = BLOCKS.iter().map(|(row, _)| row);
    blocks.chain(penalty::rows()).chain(CHECKPOINT).chain(DEVNET)
}

/// `census/peer-penalties.json`: every row, for `l3-census.py`.
pub fn listed() -> Value {
    let rows = rows().map(|row| {
        json!({
            "case": row.name(),
            "entry": row.entry,
            "what": row.what,
            "peer": row.peer(),
            "score": row.score,
        })
    });
    json!({"cases": rows.collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::super::build::meets_bits;
    use super::*;

    #[test]
    fn each_row_has_its_own_name() {
        let names: BTreeSet<_> = rows().map(Row::name).collect();
        assert_eq!(names.len(), rows().count());
    }

    #[test]
    fn the_testnet_fork_has_its_proof() {
        let headers = testnet_headers().expect("the recorded headers");
        assert_eq!(headers.len(), 255);
        let fork = testnet_fork(&headers[0], TESTNET_NONCE).expect("a block");
        assert!(meets_bits(&fork.hash, TESTNET_BITS));
    }

    #[test]
    fn peer_penalties_are_listed() {
        let want = format!("{}\n", serde_json::to_string_pretty(&listed()).expect("JSON"));
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("census/peer-penalties.json");
        if std::env::var_os("NODE_L1_WRITE_PEER_PENALTIES").is_some() {
            std::fs::write(&path, &want).expect("written");
        }
        let got = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            got == want,
            "{} is stale: NODE_L1_WRITE_PEER_PENALTIES=1 writes it",
            path.display()
        );
    }

    /// Every group builds, with its rows' cases in order.
    #[test]
    fn the_groups_have_every_row() {
        let groups = groups().expect("the groups");
        let built: Vec<_> = groups.iter().flat_map(|g| &g.tries).map(|t| t.row.name()).collect();
        assert_eq!(built, rows().map(Row::name).collect::<Vec<_>>());
    }
}
