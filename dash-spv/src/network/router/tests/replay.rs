//! The SPV handshake against Core's outbound side, replayed (C22, D14, DEC-2645 (6)): a Core
//! v24 node's side of a connection SPV dials is replayed onto the far end of a MemSocket, and
//! what the router writes is recorded there, on the socket side, never through
//! `NetConfig::capture` (O7). The dashd suites record it against dashd (`tests_handshake`).

use super::*;
use crate::test_utils::{CORE_INBOUND, CORE_OUTBOUND};

/// A Core v24 node's side of a connection SPV dialled, [`CORE_INBOUND`] with its payloads.
fn core_inbound_side(r: &SpvRouter) -> [Vec<(&'static str, Vec<u8>)>; 2] {
    let payload = |command| match command {
        "version" => version_payload(r, 1000),
        "sendcmpct" => [&[0][..], &1u64.to_le_bytes()].concat(),
        "senddsq" => vec![1],
        "ping" => 7u64.to_le_bytes().to_vec(),
        _ => vec![],
    };
    CORE_INBOUND.map(|step| step.iter().map(|&command| (command, payload(command))).collect())
}

/// C22: the router's side of the handshake matches Core's outbound side, message by message.
#[tokio::test(start_paused = true)]
async fn handshake_matches_core_outbound_replay() {
    let r = router();
    assert!(r.core.config().capture.is_none(), "recorded through the capture (O7)");
    let (peer, sock) = ordinary(&r, IP);
    let mut far = Far::new(&r, sock);
    let replay = core_inbound_side(&r);
    let mut recorded = Vec::new();
    for (step, expected) in CORE_OUTBOUND.iter().enumerate() {
        if let Some(frames) = step.checked_sub(1).map(|i| &replay[i]) {
            for (cmd, payload) in frames {
                far.send(cmd, payload);
            }
        }
        let last = expected.last().expect("a step writes something");
        until(|| far.count(last) == 1).await;
        yielded(|| false).await;
        let written: Vec<_> = far.got()[recorded.len()..].iter().map(|(c, _)| c.clone()).collect();
        assert_eq!(written, *expected, "step {step}");
        recorded.extend(written);
    }

    let version: VersionMessage = deserialize(&far.got()[0].1).expect("a version");
    assert_eq!(version.version as i32, ProtocolVersion::V24_0.get());
    assert_eq!(version.services.as_u64(), r.core.config().local_services.get());
    assert_eq!(version.relay, ClientConfig::regtest().enable_mempool_tracking, "relay");
    assert_ne!(version.nonce, 0);
    assert_eq!(far.last("pong").expect("our pong"), 7u64.to_le_bytes(), "the ping's nonce");
    let addr = addr_of(&r, &peer);
    assert_eq!(
        events(&r),
        [(NetworkEvent::PeerConnected(addr), 0), (updated(vec![addr], 1000), 0)]
    );
    assert_eq!(counted(&r.shared.counts.ignored), 3, "sendheaders2, sendcmpct, senddsq ignored");
    assert!(!peer.disconnect_requested());
}
