//! Peer churn against the whole router (SB16 S6d, C11; PLAN-r3 §4): the dial, flow, supervisor,
//! drain and timer tasks running on the paused clock while connections come and go under a
//! consumer that keeps more requests queued than the caps and its credit allow.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

use super::dial::{connects, dialling, known, v1, Double};
use super::send::get_cfheaders;
use super::*;
use crate::network::ledger::RequestError;

const HEIGHTS: u32 = 96;
const STEP: Duration = Duration::from_millis(50);
const STEPS: usize = 4000;
/// Answered heights at which each churn event is due, each once the set is full.
const STAGES: [usize; 3] = [24, 48, 72];

/// The far ends: each connection the double attached, answered as a full node that replies to
/// every ping and `getcfheaders`, with how many of its messages were read.
#[derive(Default)]
struct Nodes(BTreeMap<SocketAddr, (dash_p2p::PeerId, Far, usize)>);

impl Nodes {
    /// Answers the handshake of every connection attached since the last step, all in this one
    /// step, then every ping and `getcfheaders` sent since.
    fn serve(&mut self, r: &SpvRouter, d: &Double) {
        for (at, (peer, sock)) in d.fars.lock().iter() {
            if self.0.get(at).is_none_or(|(id, ..)| *id != peer.id()) {
                let far = Far::new(r, sock.clone());
                far.send("version", &version_payload(r, 1));
                far.send("verack", &[]);
                self.0.insert(*at, (peer.id(), far, 0));
            }
        }
        for (_, far, read) in self.0.values_mut() {
            let got = far.got()[*read..].to_vec();
            *read += got.len();
            for (cmd, payload) in got {
                match cmd.as_str() {
                    "ping" => far.send("pong", &payload),
                    "getcfheaders" => {
                        let height = u32::from_le_bytes(payload[1..5].try_into().expect("4"));
                        far.msg(super::send::cfheaders(height));
                    }
                    _ => {}
                }
            }
        }
    }
}

/// What a run saw.
#[derive(Debug, Default)]
struct Seen {
    no_credit: usize,
    failed: usize,
    saturated: usize,
    /// Sends attached to a connection the hook then closed, so its gate refused them.
    refused: usize,
    /// Most admissions in one step after a churn event.
    together: usize,
}

/// The admitted connections, in address order.
fn admitted_ids(r: &SpvRouter) -> Vec<dash_p2p::PeerId> {
    let mut outs = r.shared.outs(&r.core);
    outs.sort_by_key(|out| out.id.addr());
    outs.iter().map(|out| out.peer.id()).collect()
}

fn lose(r: &SpvRouter, id: dash_p2p::PeerId) {
    r.core.disconnect(id, Why::Processor("churn"));
}

/// Requests [`HEIGHTS`] `getcfheaders` through one subscription, keeping as many queued as its
/// credit allows and asking again for any that failed, while the connections churn: two lost at
/// once (overlapping admissions), all closed by a send hook in the middle of a route pass, the one
/// just sent to among them (gate refusals mid-batch), then one more. Returns once every height
/// was answered after all three.
async fn churn(r: &SpvRouter, d: &Double) -> Seen {
    let (mut nodes, mut seen, mut stage) = (Nodes::default(), Seen::default(), 0);
    let (attached, sent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut sub = r.subscribe(&[MessageType::CfHeaders], SubCap::for_kind(MessageType::CfHeaders));
    let (mut queued, mut asked, mut answered): (Vec<u32>, HashMap<RequestId, u32>, HashSet<u32>) =
        ((1..=HEIGHTS).rev().collect(), HashMap::new(), HashSet::new());
    for _ in 0..STEPS {
        while let Some(height) = queued.pop() {
            match sub.request(height, get_cfheaders(height), Priority::CfHeaders) {
                Ok(id) => _ = asked.insert(id, height),
                Err(RequestError::NoCredit) => {
                    seen.no_credit += 1;
                    queued.push(height);
                    break;
                }
                Err(e) => panic!("height {height}: {e}"),
            }
        }
        nodes.serve(r, d);
        let ids = admitted_ids(r);
        if stage < STAGES.len() && answered.len() >= STAGES[stage] && ids.len() == 3 {
            match stage {
                0 => ids[..2].iter().for_each(|id| lose(r, *id)),
                1 => {
                    let (core, mut lost, attached) = (r.core.clone(), false, attached.clone());
                    r.shared.hooks.send.after_attach.set(move || {
                        attached.fetch_add(1, Ordering::Relaxed);
                        if !std::mem::replace(&mut lost, true) {
                            for peer in core.peers().iter() {
                                core.disconnect(peer.id(), Why::Processor("mid-batch"));
                            }
                        }
                    });
                    let sent = sent.clone();
                    r.shared.hooks.send.after_send.set(move || {
                        sent.fetch_add(1, Ordering::Relaxed);
                    });
                }
                _ => lose(r, ids[1]),
            }
            stage += 1;
        }
        let outs = r.shared.outs(&r.core);
        seen.saturated += outs.iter().filter(|out| out.in_flight_bytes() >= out.cap()).count();
        while let Some(Some(item)) = sub.next().now_or_never() {
            match item.expect("no incomplete reply") {
                Inbound::Message {
                    request: Some(tag),
                    ..
                } if tag.last => {
                    r.request_answered(tag.id);
                    answered.insert(asked.remove(&tag.id).expect("asked"));
                }
                Inbound::RequestFailed(failed, _) => {
                    seen.failed += 1;
                    queued.push(asked.remove(&failed.id).expect("asked"));
                }
                _ => {}
            }
        }
        if answered.len() == HEIGHTS as usize && stage == STAGES.len() {
            r.shared.hooks.send.after_attach.clear();
            r.shared.hooks.send.after_send.clear();
            seen.refused = attached.load(Ordering::Relaxed) - sent.load(Ordering::Relaxed);
            return seen;
        }
        let joined = connects(r);
        tokio::time::sleep(STEP).await;
        if stage > 0 {
            seen.together = seen.together.max(connects(r) - joined);
        }
    }
    panic!("{} of {HEIGHTS} answered after {STEPS} steps: {seen:?}", answered.len());
}

/// C11 (PLAN.md SB16 acceptance): requests keep flowing through peer churn, first over AddrMan
/// peers, then over configured ones. Every height is answered, the set refills, credit ran out
/// and the consumer retried, a cap bound a pass, a send was refused for a connection
/// closed during its route pass, two replacements were admitted in one step, and no close of this
/// churn left a back-off entry.
#[tokio::test(start_paused = true)]
async fn peer_churn_keeps_requests_flowing() {
    let pinned: Vec<SocketAddr> = IPS.iter().map(|ip| SocketAddr::from((*ip, 19999))).collect();
    let mut addrman = v1();
    addrman.max_peers = 3;
    let mut configured = addrman.clone();
    configured.peers = pinned.clone();
    for (name, config) in [("addrman", addrman), ("pinned", configured)] {
        let (r, d, _clock) = dialling(&config);
        if config.peers.is_empty() {
            known(&r, 8);
        }
        r.start().await;
        let seen = churn(&r, &d).await;
        assert!(connects(&r) > 3 + 2 + 1, "{name}: {} admissions", connects(&r));
        assert!(seen.together >= 2, "{name}: no two admissions in one step: {seen:?}");
        assert!(seen.no_credit > 0, "{name}: credit never ran out: {seen:?}");
        assert!(seen.saturated > 0, "{name}: no cap ever bound: {seen:?}");
        assert!(seen.refused > 0, "{name}: no send refused mid-batch: {seen:?}");
        until(|| r.connected_count() == 3).await;
        assert!(r.shared.backoff.lock().is_empty(), "{name}: kicked");
        assert!(r.shared.dial_backoff.lock().is_empty(), "{name}: a dial failed");
        if name == "pinned" {
            let opened = d.opened.lock().clone();
            assert!(opened
                .iter()
                .all(|(at, kind, ..)| pinned.contains(at) && *kind == ConnectionType::Manual));
        }
        tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    }
}
