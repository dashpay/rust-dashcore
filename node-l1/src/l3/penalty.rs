//! A peer's score by the result class of what it sent (PLAN M5's plane `peer-penalty`), on a live
//! dashd and a live rdashd: the cases of [`crate::chain::penalties`].
//!
//! Both nodes of a group get the same arguments and blocks. A case has a connection of its own to
//! each, on which a scripted peer sends the case's messages once, each followed by a ping. What is
//! compared is the peer's `banscore` before and after each message, what the node logs of the score
//! and of the link's end, whether the link is closed, and `listbanned`. A loopback peer is never
//! discouraged, so a peer the node dialled has an address of its own, reached through a local
//! SOCKS5 stub: `getnodeaddresses` leaves it out once it is discouraged. Then another connection
//! sends the case's control, which must score nothing and stay open. Both logs must name the
//! reject a case is for.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use dashcore::network::constants::ServiceFlags;
use serde_json::{Value, json};

use super::dashd::Process;
use super::trial::{from_hex, to_hex};
use super::version::{Dashd, private_dir};
use crate::chain::penalties::{Group, Message, Row, SUBMIT, Try, groups};
use crate::chain::xcheck::peer::Peer;

/// `DISCOURAGEMENT_THRESHOLD`.
const DISCOURAGED: i64 = 100;
/// How long a node may take over one step.
const BOUND: Duration = Duration::from_secs(60);
/// How long its log may take to have what a case looks for.
const LOGGED: Duration = Duration::from_secs(10);
/// The port of a peer the node dials.
const DIALLED_PORT: u16 = 8333;

const ARGS: [&str; 12] = [
    "-listen=1",
    "-bind=127.0.0.1",
    "-listenonion=0",
    "-fixedseeds=0",
    "-v2transport=0",
    "-proxyrandomize=0",
    "-deprecatedrpc=banscore",
    "-logtimestamps=0",
    "-debug=net",
    "-debug=validation",
    "-debug=cmpctblock",
    "-debug=mempoolrej",
];

/// What one connection came to.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    /// The peer's score before the first message and after each: none once the link is closed.
    pub scores: Vec<Option<i64>>,
    /// What the node logged of the score and of the link's end, its number for the peer as `N`.
    pub lines: Vec<String>,
    pub closed: bool,
    pub banned: Value,
    /// For a peer the node dialled: whether it leaves the address out of those it knows.
    pub discouraged: Option<bool>,
}

/// One node's answers to a case.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub case: Seen,
    pub control: Seen,
}

/// Both nodes' answers to a case, or why there are none.
pub struct Outcome {
    pub row: &'static Row,
    pub dashd: Result<Answer, String>,
    pub rdashd: Result<Answer, String>,
}

impl Seen {
    /// What `row` says `sent` messages come to.
    fn of(row: &Row, sent: usize) -> Seen {
        let closed = row.score >= DISCOURAGED;
        let mut scores = vec![Some(0); sent];
        scores.push((!closed).then_some(row.score));
        let mut lines = Vec::new();
        let text = |sep: &str| match row.text {
            "" => String::new(),
            text => format!("{sep}{text}"),
        };
        if row.score > 0 {
            let over = if closed {
                " DISCOURAGE THRESHOLD EXCEEDED"
            } else {
                ""
            };
            lines.push(format!("Misbehaving: peer=N (0 -> {}){over}{}", row.score, text(": ")));
        } else if !row.text.is_empty() {
            lines.push(format!("peer=N{}", text(": ")));
        }
        if closed {
            lines.push(match row.outbound {
                true => "Disconnecting and discouraging peer N!".into(),
                false => "Warning: disconnecting but not discouraging local peer N!".into(),
            });
        }
        Seen {
            scores,
            lines,
            closed,
            banned: json!([]),
            discouraged: row.outbound.then_some(closed),
        }
    }

    /// Nothing scored by `sent` messages of a peer that is `outbound` or not.
    fn quiet(sent: usize, outbound: bool) -> Seen {
        Seen {
            scores: vec![Some(0); sent + 1],
            lines: Vec::new(),
            closed: false,
            banned: json!([]),
            discouraged: outbound.then_some(false),
        }
    }

    fn json(&self) -> Value {
        json!({
            "scores": self.scores,
            "lines": self.lines,
            "closed": self.closed,
            "banned": self.banned,
            "discouraged": self.discouraged,
        })
    }
}

impl Outcome {
    /// How the nodes part, or miss what the row says.
    pub fn missed(&self) -> Option<String> {
        let (dashd, rdashd) = match (&self.dashd, &self.rdashd) {
            (Ok(dashd), Ok(rdashd)) => (dashd, rdashd),
            (dashd, rdashd) => return Some(format!("dashd {dashd:?}, rdashd {rdashd:?}")),
        };
        if dashd != rdashd {
            return Some(format!("the nodes differ: dashd {dashd:?}, rdashd {rdashd:?}"));
        }
        let want = Answer {
            case: Seen::of(self.row, dashd.case.scores.len().saturating_sub(1)),
            control: Seen::quiet(dashd.control.scores.len().saturating_sub(1), self.row.outbound),
        };
        (*dashd != want).then(|| format!("both {dashd:?}, not {want:?}"))
    }

    pub fn json(&self) -> Value {
        let node = |answer: &Result<Answer, String>| match answer {
            Ok(a) => json!({"case": a.case.json(), "control": a.control.json()}),
            Err(e) => json!({"error": e}),
        };
        let mut row = json!({
            "entry": self.row.entry,
            "what": self.row.what,
            "peer": self.row.peer(),
            "score": self.row.score,
            "dashd": node(&self.dashd),
            "rdashd": node(&self.rdashd),
        });
        if let Some(missed) = self.missed() {
            row["error"] = missed.into();
        }
        row
    }
}

/// Every case on `dashd` and `rdashd`, their datadirs in `dir`. `Err` if a group's nodes could not
/// be set up, or part at its end, with each case missed so far; the nodes are down either way.
pub fn run(dashd: &Dashd, rdashd: &Path, dir: &Path) -> Result<BTreeMap<String, Outcome>, String> {
    let groups = groups()?;
    let mut outcomes = BTreeMap::new();
    let mut ends = Vec::new();
    std::thread::scope(|s| {
        let runs: Vec<_> = groups
            .iter()
            .map(|group| {
                let node = |name: &'static str, binary| {
                    s.spawn(move || Node::run(group, name, binary, dir))
                };
                (group, node("dashd", dashd.binary.as_path()), node("rdashd", rdashd))
            })
            .collect();
        for (group, core, node) in runs {
            let ended = |name, run: std::thread::ScopedJoinHandle<'_, _>| {
                let ended: Result<Ended, String> = run.join().map_err(|_| "panicked".to_owned())?;
                ended.map_err(|e| format!("{}, {name}: {e}", group.name))
            };
            let (core, node) = (ended("dashd", core)?, ended("rdashd", node)?);
            if core.end.is_err() || core.end != node.end {
                let (core, node) = (core.end, node.end);
                ends.push(format!("{}: dashd ends at {core:?}, rdashd at {node:?}", group.name));
            }
            for ((case, dashd), rdashd) in group.tries.iter().zip(core.answers).zip(node.answers) {
                let outcome = Outcome {
                    row: case.row,
                    dashd,
                    rdashd,
                };
                outcomes.insert(case.row.name(), outcome);
            }
        }
        Ok::<_, String>(())
    })?;
    if ends.is_empty() {
        return Ok(outcomes);
    }
    let missed = |(name, o): (&String, &Outcome)| Some(format!("{name}: {}", o.missed()?));
    ends.extend(outcomes.iter().filter_map(missed));
    Err(ends.join("\n"))
}

struct Ended {
    answers: Vec<Result<Answer, String>>,
    /// The tip and the best header after the last case, if the node then stopped as asked.
    end: Result<Value, String>,
}

struct Node<'a> {
    process: Process,
    group: &'a Group,
    /// The SOCKS5 stub the node dials through.
    stub: TcpListener,
}

/// A connection and the node's number for it.
struct Link {
    peer: Peer,
    id: i64,
}

impl Node<'_> {
    fn run(group: &Group, name: &str, binary: &Path, dir: &Path) -> Result<Ended, String> {
        let stub = TcpListener::bind((Ipv4Addr::LOCALHOST, node_test_ports::free_port()))
            .and_then(|stub| stub.set_nonblocking(true).map(|()| stub))
            .map_err(|e| format!("the stub: {e}"))?;
        let proxy = stub.local_addr().map_err(|e| format!("the stub: {e}"))?;
        let mut args = group.args.clone();
        args.extend(ARGS.map(str::to_owned));
        args.push(format!("-proxy={proxy}"));
        let datadir = private_dir(dir, &format!("{}-{name}", group.name))?;
        let process = Process::start(binary, &datadir, &args, group.mocktime)?;
        process.wait_loaded()?;
        let node = Node {
            process,
            group,
            stub,
        };
        for (at, block) in (1..).zip(&group.blocks) {
            match node.rpc("submitblock", json!([to_hex(block)]))? {
                Value::Null => {}
                refused => return Err(format!("the block at {at}: {refused}")),
            }
        }
        if !group.first.is_empty() {
            let first = node.talk(None, &group.first, None)?;
            if first != Seen::quiet(group.first.len(), false) {
                return Err(format!("the first messages: {first:?}"));
            }
        }
        let own = node.rpc("getblockhash", json!([group.own]))?;
        let own = node.rpc("getblock", json!([own, 0]))?;
        let own = from_hex(own.as_str().unwrap_or_default())?;
        let tries = (0..).zip(&group.tries);
        let answers = tries.map(|(i, case)| node.case(i, case, &own)).collect();
        Ok(Ended {
            answers,
            end: node.end(),
        })
    }

    fn end(self) -> Result<Value, String> {
        let info = self.rpc("getblockchaininfo", json!([]))?;
        self.process.stop()?;
        Ok(json!([info["blocks"], info["headers"], info["bestblockhash"]]))
    }

    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        self.process.rpc().ok(method, params)
    }

    fn case(&self, i: u8, case: &Try, own: &[u8]) -> Result<Answer, String> {
        let (row, script) = (case.row, &case.script);
        // A network group each, so that no address takes another's place among the node's.
        let address = |third| row.outbound.then(|| format!("15.{}.{third}.1", 60 + i));
        let own_control;
        let control = match script.control.is_empty() {
            true => {
                own_control = Message::of(row.entry, own)?;
                &own_control
            }
            false => &script.control,
        };
        // Later cases build on what the control sends, so it runs after a miss too.
        let case = self.talk(address(1), &script.messages, Some(row));
        let control = self.talk(address(2), control, None);
        Ok(Answer {
            case: case?,
            control: control.map_err(|e| format!("the control: {e}"))?,
        })
    }

    /// `messages` on a connection of their own, which the node opens to `address` if there is one,
    /// and what `row` says of them awaited.
    fn talk(
        &self,
        address: Option<String>,
        messages: &[Message],
        row: Option<&Row>,
    ) -> Result<Seen, String> {
        self.until("no peer", || Ok(self.peers()?.is_empty()))?;
        if let Some(address) = &address {
            let added = self.rpc("addpeeraddress", json!([address, DIALLED_PORT]))?;
            if added["success"] != true || self.discourages(address)? {
                return Err(format!("addpeeraddress {address}: {added}"));
            }
        }
        let mut log = Log::from_here(&self.process)?;
        let mut link = self.connect(address.as_deref())?;
        let mut scores = vec![self.score(link.id)?];
        let mut closed = false;
        for message in messages {
            if closed {
                return Err(format!("closed before {}", message.command));
            }
            if message.command == SUBMIT {
                self.rpc(SUBMIT, json!([to_hex(&message.payload)]))?;
                link.peer.pinged().map_err(|e| format!("{SUBMIT}: {e}"))?;
            } else {
                let told = link.peer.tell(message.command, &message.payload, message.reply);
                closed = told.map_err(|e| format!("{}: {e}", message.command))?;
            }
            scores.push(if closed {
                None
            } else {
                self.score(link.id)?
            });
        }
        let want = row.map(|row| Seen::of(row, messages.len()).lines).unwrap_or_default();
        let reason = row.map_or("", |row| row.reason);
        let mut lines = log.lines_of(link.id, &want, reason)?;
        if closed {
            self.until("the peer gone", || Ok(self.score(link.id)?.is_none()))?;
        } else {
            // The log may have come after the pong.
            link.peer.pinged().map_err(|e| e.to_string())?;
            scores.pop();
            scores.push(self.score(link.id)?);
            if lines == want {
                lines = log.lines_of(link.id, &want, reason)?;
            }
        }
        Ok(Seen {
            scores,
            lines,
            closed,
            banned: self.rpc("listbanned", json!([]))?,
            discouraged: address.map(|address| self.discourages(&address)).transpose()?,
        })
    }

    fn connect(&self, address: Option<&str>) -> Result<Link, String> {
        let stream = match address {
            Some(address) => self.dialled(address)?,
            None => TcpStream::connect_timeout(&self.process.p2p_addr()?, BOUND)
                .map_err(|e| format!("connect: {e}"))?,
        };
        let mut peer = Peer::over(stream, self.group.network).map_err(|e| e.to_string())?;
        let services = ServiceFlags::NETWORK | ServiceFlags::HEADERS_COMPRESSED;
        peer.handshake_as(services, self.group.mocktime, self.group.agent, BOUND)
            .map_err(|e| e.to_string())?;
        peer.pinged().map_err(|e| e.to_string())?;
        let name = match address {
            Some(address) => format!("{address}:{DIALLED_PORT}"),
            None => peer.local_addr().map_err(|e| e.to_string())?.to_string(),
        };
        let peers = self.peers()?;
        let id = peers.iter().find(|p| p["addr"] == name.as_str()).and_then(|p| p["id"].as_i64());
        Ok(Link {
            peer,
            id: id.ok_or_else(|| format!("no peer {name} in {peers:?}"))?,
        })
    }

    /// The node's connection to `address`, which it opens now.
    fn dialled(&self, address: &str) -> Result<TcpStream, String> {
        let address = format!("{address}:{DIALLED_PORT}");
        std::thread::scope(|s| {
            let params = json!([address, "outbound-full-relay", false]);
            let dial = s.spawn(|| self.rpc("addconnection", params));
            let (asked, mut stream) = self.asked()?;
            if asked != address {
                return Err(format!("the node dials {asked}, not {address}"));
            }
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .map_err(|e| format!("the stub: {e}"))?;
            dial.join().map_err(|_| "the dial panicked")??;
            Ok(stream)
        })
    }

    /// Whether the node leaves `address`, which it was given, out of the ones it knows.
    fn discourages(&self, address: &str) -> Result<bool, String> {
        let known = self.rpc("getnodeaddresses", json!([0]))?;
        let known = known.as_array().ok_or_else(|| format!("getnodeaddresses: {known}"))?;
        Ok(known.iter().all(|a| a["address"] != address))
    }

    /// The next connection the node asks the stub for, not yet answered.
    fn asked(&self) -> Result<(String, TcpStream), String> {
        let mut stream = None;
        self.until("a dial", || {
            stream = self.stub.accept().ok().map(|(stream, _)| stream);
            Ok(stream.is_some())
        })?;
        let mut stream = stream.ok_or("no dial")?;
        let asked = request(&mut stream).map_err(|e| format!("the stub: {e}"))?;
        Ok((asked, stream))
    }

    fn peers(&self) -> Result<Vec<Value>, String> {
        let peers = self.rpc("getpeerinfo", json!([]))?;
        peers.as_array().cloned().ok_or_else(|| format!("getpeerinfo: {peers}"))
    }

    /// Peer `id`'s score, or none once it is gone.
    fn score(&self, id: i64) -> Result<Option<i64>, String> {
        let peers = self.peers()?;
        let Some(peer) = peers.iter().find(|p| p["id"] == id) else {
            return Ok(None);
        };
        peer["banscore"].as_i64().map(Some).ok_or_else(|| format!("no banscore in {peer}"))
    }

    fn until(
        &self,
        what: &str,
        mut done: impl FnMut() -> Result<bool, String>,
    ) -> Result<(), String> {
        let start = Instant::now();
        while !done()? {
            if start.elapsed() > BOUND {
                return Err(format!("not {what} in {BOUND:?}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

/// A SOCKS5 client's greeting, answered, and the address it asks for, by name as both nodes do.
fn request(stream: &mut TcpStream) -> std::io::Result<String> {
    fn take(stream: &mut TcpStream, n: u8) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0; usize::from(n)];
        stream.read_exact(&mut buf).map(|()| buf)
    }
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(BOUND))?;
    let methods = take(stream, 2)?[1];
    take(stream, methods)?;
    stream.write_all(&[5, 0])?;
    let head = take(stream, 5)?;
    if head[3] != 3 {
        return Err(std::io::Error::other(format!("an address of type {}", head[3])));
    }
    let host = take(stream, head[4])?;
    let port = take(stream, 2)?;
    Ok(format!("{}:{}", String::from_utf8_lossy(&host), u16::from_be_bytes([port[0], port[1]])))
}

/// A node's `debug.log` from one point on.
struct Log {
    file: std::fs::File,
    start: u64,
}

impl Log {
    fn from_here(process: &Process) -> Result<Log, String> {
        let path = process.debug_log();
        let open = || {
            let mut file = std::fs::File::open(&path)?;
            let start = file.seek(SeekFrom::End(0))?;
            Ok::<_, std::io::Error>(Log {
                file,
                start,
            })
        };
        open().map_err(|e| format!("{}: {e}", path.display()))
    }

    /// What it says of peer `id`'s score and its end, once that is `want` and it names `reason`.
    /// `Err` if it never names it; other lines than `want` are returned as they are.
    fn lines_of(&mut self, id: i64, want: &[String], reason: &str) -> Result<Vec<String>, String> {
        let start = Instant::now();
        loop {
            let mut text = Vec::new();
            self.file
                .seek(SeekFrom::Start(self.start))
                .and_then(|_| self.file.read_to_end(&mut text))
                .map_err(|e| format!("the log: {e}"))?;
            let text = String::from_utf8_lossy(&text);
            let lines: Vec<String> = text.lines().filter_map(|l| score_line(l, id)).collect();
            let named = text.contains(reason);
            if named && lines == want {
                return Ok(lines);
            }
            if start.elapsed() > LOGGED {
                return match named {
                    true => Ok(lines),
                    false => Err(format!("the log has no {reason:?}, and of the score {lines:?}")),
                };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// `line` if it is of peer `id`'s score or the end that brings, with `N` for the number.
fn score_line(line: &str, id: i64) -> Option<String> {
    let line = match line.strip_prefix('[') {
        Some(rest) => rest.split_once("] ")?.1,
        None => line,
    };
    let (peer, last) = (format!("peer={id}"), format!(" peer {id}!"));
    if line.starts_with("Misbehaving: ") || line.starts_with(&format!("{peer}: ")) {
        let (before, after) = line.split_once(&peer)?;
        let whole = !after.starts_with(|c: char| c.is_ascii_digit());
        return whole.then(|| format!("{before}peer=N{after}"));
    }
    let end = line.contains("discouraging") || line.starts_with("Disconnecting ");
    let before = line.strip_suffix(&last)?;
    end.then(|| format!("{before} peer N!"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_lines_are_the_peers_own() {
        for (line, want) in [
            ("Misbehaving: peer=3 (0 -> 10): a", Some("Misbehaving: peer=N (0 -> 10): a")),
            ("[net] peer=3: a", Some("peer=N: a")),
            ("Misbehaving: peer=31 (0 -> 10)", None),
            (
                "Disconnecting and discouraging peer 3!",
                Some("Disconnecting and discouraging peer N!"),
            ),
            ("received: ping (8 bytes) peer=3", None),
            ("socket closed for peer=3: a", None),
        ] {
            assert_eq!(score_line(line, 3).as_deref(), want, "{line}");
        }
    }
}
