use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dash_spv::network::TransportPreference;
use dash_spv::test_utils::{Frame, Relay, SuiteNetwork, TestChain, CORE_INBOUND, CORE_OUTBOUND};
use dashcore::consensus::{deserialize, serialize};
use dashcore::network::address::Address;
use dashcore::network::constants::ServiceFlags;
use dashcore::network::message_network::VersionMessage;

use super::helpers::{wait_for_sync, PeerTracker};
use super::setup::{create_and_start_client, TestContext};

/// Each side's messages of the first relayed connection, in the order the relay read them, up to
/// the later of the client's first `ping` and first `pong`, or all of them if either is missing.
/// The router sends its first `ping` once per drain pass, so its `pong` can go first (DEC-3298).
fn handshake(frames: &[Frame]) -> Vec<&Frame> {
    let mut first: Vec<_> = frames.iter().filter(|f| f.conn == 0).collect();
    let ours = |command: &str| first.iter().position(|f| f.from_client && f.command == command);
    let end = ours("ping").zip(ours("pong")).map_or(first.len(), |(ping, pong)| ping.max(pong) + 1);
    first.truncate(end);
    first
}

fn version(frame: &Frame) -> VersionMessage {
    assert_eq!(frame.command, "version");
    deserialize(&frame.payload).expect("a version message")
}

/// The transcript as text: one line per message, `>` the client's and `<` the node's.
fn transcript<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> String {
    let mut text = String::new();
    for f in frames {
        let side = if f.from_client {
            '>'
        } else {
            '<'
        };
        let _ = write!(text, "{} {side} {} ({} bytes)", f.conn, f.command, f.payload.len());
        if f.command == "version" {
            let v = version(f);
            let _ = write!(
                text,
                " version={} services={} user_agent={:?} start_height={} relay={}",
                v.version, v.services, v.user_agent, v.start_height, v.relay
            );
        }
        text.push('\n');
    }
    text
}

/// Runs a client through a relay to the suite's dashd until it has synced, and returns what the
/// relay saw. The transcript goes to stderr and into the test's log directory.
async fn recorded(preference: TransportPreference, name: &str) -> (Vec<Frame>, PeerTracker) {
    let ctx = TestContext::new(TestChain::Minimal).await.expect("dashd");
    let relay = Relay::start(ctx.dashd.addr, Duration::ZERO).await;
    let mut config = ctx.client_config.clone();
    config.peers.clear();
    config.add_peer(relay.addr());
    config.transport_preference = preference;
    let mut handle = create_and_start_client(&config, Arc::clone(&ctx.wallet)).await;
    wait_for_sync(&mut handle.progress_receiver, ctx.dashd.initial_height).await;
    let mut tracker = PeerTracker::default();
    tracker.update(&mut handle.network_event_receiver);
    handle.shutdown().await;
    let frames = relay.frames();
    let network = if crate::Net::ROUTER {
        "router"
    } else {
        "legacy"
    };
    eprintln!("{network} {name}, to our first ping and pong:\n{}", transcript(handshake(&frames)));
    let file = ctx.storage_dir.path().join("logs").join(format!("{name}-{network}.txt"));
    std::fs::write(file, transcript(&frames)).expect("write the transcript");
    (frames, tracker)
}

/// K4 (DEC-2645 (6), DEC-3173 Q6): at `V1Only`, the router's side of the handshake against dashd
/// is [`CORE_OUTBOUND`], dashd's side is [`CORE_INBOUND`], and our `version` says start height 0
/// (DEC-2734). The legacy target records its transcript only.
#[tokio::test]
async fn handshake_matches_core_outbound_against_dashd() {
    out_under_rdashd!();
    if std::env::var("SKIP_DASHD_TESTS").is_ok() {
        return;
    }
    let (frames, tracker) = recorded(TransportPreference::V1Only, "handshake-v1").await;
    if !crate::Net::ROUTER {
        return;
    }
    check_handshake(&frames);
    assert_eq!(tracker.connected, 1, "one connection");
}

/// K4's checks on a recorded V1 handshake: our side up to our `ping` is [`CORE_OUTBOUND`] without
/// `pong`, in order, and our `pong` answers dashd's `ping` before or after it; dashd's side is
/// [`CORE_INBOUND`]; each step follows dashd's trigger; our `version` says start height 0.
fn check_handshake(frames: &[Frame]) {
    let shake = handshake(frames);
    let ours: Vec<_> = shake.iter().filter(|f| f.from_client).map(|f| f.command.as_str()).collect();
    let (before, after) = CORE_OUTBOUND.split_at(2);
    let before = before.concat();
    let unponged: Vec<_> = ours.iter().copied().filter(|&c| c != "pong").collect();
    assert_eq!(unponged[..unponged.len().min(before.len())], before, "our side, to our ping");
    assert!(after.concat().iter().all(|c| ours.contains(c)), "our side has our pong: {ours:?}");
    assert!(!ours.contains(&"senddsq"), "we take no CoinJoin queues");
    let theirs: Vec<_> =
        shake.iter().filter(|f| !f.from_client).map(|f| f.command.as_str()).collect();
    let inbound = CORE_INBOUND.concat();
    assert_eq!(theirs[..theirs.len().min(inbound.len())], inbound, "dashd's side");

    let at = |from_client, command: &str| {
        shake.iter().position(|f| f.from_client == from_client && f.command == command)
    };
    assert_eq!(at(true, "version"), Some(0), "our version comes first");
    for (step, trigger) in [(1, "version"), (2, "ping")] {
        let cause = at(false, trigger).expect("dashd's trigger");
        for command in CORE_OUTBOUND[step] {
            assert!(at(true, command) > Some(cause), "{command} before dashd's {trigger}");
        }
    }
    let ping = shake.iter().find(|f| !f.from_client && f.command == "ping").expect("dashd pings");
    let pong = shake.iter().find(|f| f.from_client && f.command == "pong").expect("our pong");
    assert_eq!(pong.payload, ping.payload, "the ping's nonce");

    let ours = version(shake[0]);
    assert_eq!(ours.start_height, 0, "DEC-2734");
}

/// The first connection of a recorded V1 handshake, one `> command` (ours) or `< command`
/// (dashd's) per line, as frames: each `version` with its side's start height, and the nonce of
/// dashd's `ping` in our `pong`.
fn frames_of(transcript: &str) -> Vec<Frame> {
    let unspecified: SocketAddr = ([0u8, 0, 0, 0], 0).into();
    let address = Address::new(&unspecified, ServiceFlags::NONE);
    transcript
        .lines()
        .map(|line| {
            let (side, command) = line.trim().split_once(' ').expect("a side and a command");
            let from_client = side == ">";
            let payload = match command {
                "version" => serialize(&VersionMessage::new(
                    ServiceFlags::NONE,
                    0,
                    address.clone(),
                    address.clone(),
                    0,
                    String::new(),
                    if from_client {
                        0
                    } else {
                        200
                    },
                    true,
                    [0; 32],
                )),
                "ping" | "pong" => vec![u8::from(from_client == (command == "pong")); 8],
                _ => Vec::new(),
            };
            Frame {
                conn: 0,
                from_client,
                command: command.to_owned(),
                payload,
            }
        })
        .collect()
}

/// Our `ping` first, as the router wrote it against dashd 23.1.0 at d29e112bcd (r4).
const PING_FIRST: &str = "> version\n< version\n< sendaddrv2\n< verack\n> sendaddrv2\n> verack\n\
    > getaddr\n> sendheaders2\n> sendcmpct\n> ping\n> getcfheaders\n> getheaders2\n< sendheaders2\n\
    < sendcmpct\n< senddsq\n< ping\n< pong\n< cfheaders\n< headers2\n> pong";

/// Our `pong` first: dashd's `verack` and `ping` in one drain pass, as the router wrote it against
/// dashd 23.1.0 in the r4 fail-first run, then the `ping` that pass sends last.
const PONG_FIRST: &str = "> version\n< version\n< sendaddrv2\n< verack\n> sendaddrv2\n> verack\n\
    > getaddr\n< sendheaders2\n< sendcmpct\n< senddsq\n< ping\n> sendheaders2\n> sendcmpct\n\
    > pong\n> ping";

#[test]
fn k4_takes_our_ping_and_pong_in_either_order() {
    out_under_rdashd!();
    check_handshake(&frames_of(PING_FIRST));
    check_handshake(&frames_of(PONG_FIRST));
}

#[test]
fn k4_names_a_missing_ping() {
    out_under_rdashd!();
    let err = std::panic::catch_unwind(|| {
        check_handshake(&frames_of(&PONG_FIRST.replace("\n> ping", "")));
    })
    .expect_err("missing ping should panic");
    let msg = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(msg.contains("our side, to our ping"), "unexpected panic: {msg}");
}

/// DEC-3173 Q6: under V2 the handshake with dashd completes, and the client syncs through it.
#[tokio::test]
async fn handshake_completes_over_v2_against_dashd() {
    out_under_rdashd!();
    if std::env::var("SKIP_DASHD_TESTS").is_ok() {
        return;
    }
    let (frames, tracker) = recorded(TransportPreference::V2Only, "handshake-v2").await;
    assert!(frames.is_empty(), "V1 messages on a V2 connection: {}", transcript(&frames));
    assert_eq!(tracker.connected, 1, "one connection");
}
