//! The disconnect path's timing and the handle `discourage` takes (SB6 Opus-high M1 and m5).
//!
//! Core's handler keeps a reference on the node, so `MaybeDiscourageAndDisconnect` discourages
//! a peer the socket thread already removed (v24.0.7 net.cpp:3728-3746, net_processing.cpp:5863-5906).
//! Core's socket thread runs `DisconnectNodes` once per `SocketHandler` pass: a mark waits for
//! the next pass (500 ms, or a socket event: an accept, a new peer or, here while a peer is marked
//! or the network is inactive, any peer's read or send), the linger sends `SHUT_WR`, and the
//! remote's close after it ends the linger early (net.cpp:111-120, 2486-2490, 2620-2640). A
//! lingering socket that turns readable keeps Core's loop polling, so our side is shut at once
//! (net.cpp:2376-2415).
//!
//! The tests run on a paused current-thread runtime: yielding lets every task run without
//! moving time, so "before the next pass" is exact.

mod common;

use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use common::{PASS, attach, attach_with, core, core_with, run_until, settle, settle_until};
use dash_p2p::conn::{ConnectionType, Permissions, Why};
use dash_p2p::sock::NetSocket;
#[cfg(target_os = "linux")]
use dash_p2p::sock::TcpSocket;
#[cfg(feature = "inbound")]
use dash_p2p::{Address, NetAddr, Service, ServiceFlags};
use dash_p2p::{CommandString, MemSocket, OpenRequest, OutMsg, Target};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

/// The peer's remote end reads EOF: our side sent `SHUT_WR` (or closed).
fn remote_sees_eof(theirs: &MemSocket) -> bool {
    matches!(theirs.try_read(&mut [0u8; 1]), Ok(0))
}

/// M1: a peer that misbehaved and then closed is gone from the table when the processor
/// discourages it; the handle still reaches the address.
#[tokio::test(start_paused = true)]
async fn discourage_reaches_a_peer_the_sweep_removed() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    let addr = peer.addr().service.addr.clone();
    theirs.close();
    run_until(|| core.peers().is_empty()).await;
    assert!(core.peer(peer.id()).is_none());

    assert!(core.discourage(&peer));
    assert!(core.banlist().is_discouraged(&addr));

    // A second connection from the same address is not marked (Core v24.0.7:
    // net_processing.cpp:5901-5904, only `pnode.fDisconnect = true`).
    let (ours2, _theirs2) = MemSocket::pair();
    let again = attach(&core, ours2, [10, 0, 0, 1]);
    let (ours3, _theirs3) = MemSocket::pair();
    let other = attach(&core, ours3, [10, 0, 0, 2]);
    assert!(core.discourage(&peer));
    assert!(core.banlist().is_discouraged(&addr));
    assert!(!again.disconnect_requested());
    assert!(!other.disconnect_requested());
}

/// M1: Core's exemptions hold on a removed handle too, in Core's order: `noban`, then manual,
/// then a local address (disconnected but not discouraged). A `noban` or manual peer on a local
/// address is kept, not disconnected.
// Core: net_processing.cpp:5845-5862
#[tokio::test(start_paused = true)]
async fn discourage_exemptions_hold_after_removal() {
    let core = core();
    let cases = [
        ([10, 0, 0, 3], ConnectionType::Inbound, Permissions::NO_BAN, false),
        ([10, 0, 0, 4], ConnectionType::Manual, Permissions::NONE, false),
        ([127, 0, 0, 1], ConnectionType::Inbound, Permissions::NONE, true),
        ([127, 0, 0, 1], ConnectionType::Inbound, Permissions::NO_BAN, false),
        ([127, 0, 0, 1], ConnectionType::Manual, Permissions::NONE, false),
    ];
    for (ip, conn_type, permissions, disconnected) in cases {
        let (ours, theirs) = MemSocket::pair();
        let peer = attach_with(&core, ours, ip, |a| {
            a.conn_type = conn_type;
            a.permissions = permissions;
        });
        theirs.close();
        run_until(|| core.peer(peer.id()).is_none()).await;
        assert_eq!(core.discourage(&peer), disconnected, "{conn_type:?} {permissions:?} {ip:?}");
        assert!(!core.banlist().is_discouraged(&peer.addr().service.addr), "{ip:?}");
    }
}

/// m5: a mark does not wake the sweep; the linger starts on the next 500 ms pass.
#[tokio::test(start_paused = true)]
async fn a_mark_waits_for_the_next_pass() {
    let core = core();
    let (ours, _theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    settle().await;

    core.disconnect(peer.id(), Why::Processor("test"));
    settle().await;
    assert!(peer.disconnect_requested());
    assert!(peer.linger_until().is_none(), "a mark woke the sweep");

    tokio::time::sleep(PASS).await;
    settle().await;
    assert!(peer.linger_until().is_some());
}

/// R-m1: another peer's read is a socket event, so the pass it runs starts a marked peer's
/// linger (and sends its FIN) at once, as Core's wait returns on any socket's readiness
/// (net.cpp:2423). Four bytes, a partial header, complete nothing and close nothing.
#[tokio::test(start_paused = true)]
async fn another_peers_read_starts_the_linger() {
    let core = core();
    let (a_ours, a_theirs) = MemSocket::pair();
    let (b_ours, b_theirs) = MemSocket::pair();
    let a = attach(&core, a_ours, [10, 0, 0, 1]);
    let b = attach(&core, b_ours, [10, 0, 0, 2]);
    settle().await;
    core.disconnect(a.id(), Why::Processor("test"));
    settle().await;
    assert!(a.linger_until().is_none());

    b_theirs.inject(&[0; 4]);
    assert!(settle_until(|| a.linger_until().is_some()).await, "the read ran no pass");
    assert!(remote_sees_eof(&a_theirs), "the linger sent no FIN");
    assert!(!b.disconnect_requested());
}

/// The network going inactive wakes no pass by itself, but the next read runs one, which marks
/// every peer.
// Core: net.cpp:2067-2201 CConnman::DisconnectNodes
#[tokio::test(start_paused = true)]
async fn a_read_on_an_inactive_network_marks_every_peer() {
    let core = core();
    let (a_ours, _a_theirs) = MemSocket::pair();
    let (b_ours, b_theirs) = MemSocket::pair();
    let a = attach(&core, a_ours, [10, 0, 0, 1]);
    let b = attach(&core, b_ours, [10, 0, 0, 2]);
    settle().await;
    core.set_network_active(false);
    settle().await;
    assert!(!a.disconnect_requested(), "the change ran a pass");

    b_theirs.inject(&[0; 4]);
    assert!(settle_until(|| a.disconnect_requested()).await, "the read ran no pass");
    assert!(b.disconnect_requested());
}

/// R-m1: a push to another peer's empty queue is sent within a pass (Core's wakeup pipe,
/// net.cpp:4896-4904), which starts a marked peer's linger at once.
#[tokio::test(start_paused = true)]
async fn a_push_to_another_peer_starts_the_linger() {
    let core = core();
    let (a_ours, a_theirs) = MemSocket::pair();
    let (b_ours, b_theirs) = MemSocket::pair();
    let a = attach(&core, a_ours, [10, 0, 0, 1]);
    let b = attach(&core, b_ours, [10, 0, 0, 2]);
    settle().await;
    core.disconnect(a.id(), Why::Processor("test"));
    settle().await;
    assert!(a.linger_until().is_none());

    core.push(&b, OutMsg::new(CommandString::from_static("ping"), vec![0; 8]));
    assert!(settle_until(|| a.linger_until().is_some()).await, "the send ran no pass");
    assert!(remote_sees_eof(&a_theirs), "the linger sent no FIN");
    assert!(!b_theirs.drain().is_empty());
}

/// R-m1: Core writes its wakeup pipe once a new node is listed (net.cpp:2021-2022, 3663-3664),
/// so attaching another peer runs a pass that starts a marked peer's linger.
#[tokio::test(start_paused = true)]
async fn attaching_another_peer_starts_the_linger() {
    let core = core();
    let (a_ours, _a_theirs) = MemSocket::pair();
    let a = attach(&core, a_ours, [10, 0, 0, 1]);
    settle().await;
    core.disconnect(a.id(), Why::Processor("test"));
    settle().await;
    assert!(a.linger_until().is_none());

    let (b_ours, _b_theirs) = MemSocket::pair();
    attach(&core, b_ours, [10, 0, 0, 2]);
    assert!(settle_until(|| a.linger_until().is_some()).await, "the attach ran no pass");
}

/// R-m1: a listening socket's readiness ends Core's wait (net.cpp:2423, 2579-2590), so even a
/// refused `accept` runs a pass that starts a marked peer's linger.
#[cfg(feature = "inbound")]
#[tokio::test(start_paused = true)]
async fn a_refused_accept_starts_the_linger() {
    let core = core();
    let (a_ours, _a_theirs) = MemSocket::pair();
    let a = attach(&core, a_ours, [10, 0, 0, 1]);
    settle().await;
    core.disconnect(a.id(), Why::Processor("test"));
    settle().await;
    assert!(a.linger_until().is_none());

    let (b_ours, _b_theirs) = MemSocket::pair();
    let addr = Address {
        service: Service::new(NetAddr::ipv4([10, 0, 0, 2]), 19899),
        services: ServiceFlags::NODE_NETWORK,
        time: 0,
    };
    let refused =
        core.accept(Arc::new(b_ours), addr, Service::default(), Permissions::NONE, false, &|| true);
    assert!(refused.is_none());
    assert!(settle_until(|| a.linger_until().is_some()).await, "the accept ran no pass");
}

/// m5: the linger's `SHUT_WR` reaches the remote before the linger ends, and the remote's close
/// after it ends the linger at once, not on the next pass.
#[tokio::test(start_paused = true)]
async fn the_remotes_close_after_our_fin_ends_the_linger() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    settle().await;
    core.disconnect(peer.id(), Why::Processor("test"));
    run_until(|| peer.linger_until().is_some()).await;
    settle().await;

    assert!(remote_sees_eof(&theirs), "the linger sent no FIN");
    assert!(core.peer(peer.id()).is_some());

    let start = tokio::time::Instant::now();
    theirs.close();
    assert!(settle_until(|| core.peers().is_empty()).await, "the close waited for a pass");
    assert!(start.elapsed() < PASS);
}

/// A [`MemSocket`] whose shutdown events the test sends.
struct EventSocket {
    inner: MemSocket,
    events: Mutex<UnboundedReceiver<()>>,
}

impl NetSocket for EventSocket {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.try_read(buf)
    }

    fn poll_peek(&self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.inner.poll_peek(cx)
    }

    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_write_ready(cx)
    }

    fn try_send(&self, buf: &[u8], more: bool) -> io::Result<usize> {
        self.inner.try_send(buf, more)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown_write()
    }

    fn poll_shutdown_event(&self, cx: &mut Context<'_>) -> Poll<()> {
        match self.events.lock().unwrap().poll_recv(cx) {
            Poll::Ready(Some(())) => Poll::Ready(()),
            _ => Poll::Pending,
        }
    }

    fn close(&self) {
        NetSocket::close(&self.inner);
    }
}

/// BL-458: the acknowledgement of our FIN is an event on the lingering socket, which ends
/// Core's edge-triggered wait. The pass it runs starts another marked peer's linger; before our
/// shutdown the socket reports nothing.
#[tokio::test(start_paused = true)]
async fn an_acknowledged_fin_runs_a_pass() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let (events, rx) = unbounded_channel();
    let sock = EventSocket {
        inner: ours,
        events: Mutex::new(rx),
    };
    let a = attach_with(&core, MemSocket::pair().0, [10, 0, 0, 1], |a| a.sock = Arc::new(sock));
    let (b_ours, b_theirs) = MemSocket::pair();
    let b = attach(&core, b_ours, [10, 0, 0, 2]);
    settle().await;
    core.disconnect(a.id(), Why::Processor("test"));
    events.send(()).unwrap();
    settle().await;
    assert!(a.linger_until().is_none(), "an event before our shutdown ran a pass");

    run_until(|| a.linger_until().is_some()).await;
    settle().await;
    assert!(remote_sees_eof(&theirs), "the linger sent no FIN");
    core.disconnect(b.id(), Why::Processor("test"));
    settle().await;
    assert!(b.linger_until().is_none());

    events.send(()).unwrap();
    assert!(settle_until(|| b.linger_until().is_some()).await, "the event ran no pass");
    assert!(remote_sees_eof(&b_theirs), "the linger sent no FIN");
}

/// BL-458: a TCP socket reports our shutdown at once and its acknowledgement when it comes,
/// which a receiver with nothing to send delays by 40 ms; then nothing. A send still fails at
/// once.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_tcp_socket_reports_its_fins_acknowledgement() {
    use std::os::fd::AsRawFd;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ours = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (theirs, _) = listener.accept().await.unwrap();
    let ours = TcpSocket::new(ours).unwrap();
    let event =
        || tokio::time::timeout(PASS, std::future::poll_fn(|cx| ours.poll_shutdown_event(cx)));
    ours.try_send(&[0; 24], false).unwrap();
    // Delay the receiver's acknowledgements from here on.
    let off: libc::c_int = 0;
    // SAFETY: `off` is a `c_int` that lives past the call, and the length is its size.
    let rc = unsafe {
        libc::setsockopt(
            theirs.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&raw const off).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);

    ours.shutdown_write().unwrap();
    event().await.expect("the shutdown is an event");
    assert_eq!(ours.try_send(&[0; 24], false).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    event().await.expect("the acknowledgement is an event");
    event().await.expect_err("nothing more happened to the socket");
}

/// Their close of a live, flushed peer is Core's graceful close: the reader's EOF sets
/// `fOtherSideDisconnected` ("avoid lingering", net.cpp:2619-2627), so the next pass, which the
/// read runs at once, removes the peer without a linger (P2a-net D33, Opus wire r1 O1).
#[tokio::test(start_paused = true)]
async fn their_close_of_a_live_peer_never_lingers() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    settle().await;
    assert!(peer.send_queue_empty() && !peer.disconnect_requested());

    let start = tokio::time::Instant::now();
    theirs.close();
    assert!(settle_until(|| core.peers().is_empty()).await, "their close waited for a pass");
    assert!(peer.other_side_disconnected());
    assert_eq!(peer.linger_until(), None, "their close lingered");
    assert!(start.elapsed() < PASS);
}

/// D43: their FIN before our `SHUT_WR` makes the lingering socket readable, so our side is shut
/// at once (no 500 ms wait), and their FIN then ends the linger.
#[tokio::test(start_paused = true)]
async fn their_fin_before_ours_shuts_our_side_at_once() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    settle().await;
    core.disconnect(peer.id(), Why::Processor("test"));
    settle().await;
    assert!(peer.linger_until().is_none());

    let start = tokio::time::Instant::now();
    theirs.shutdown_write().unwrap();
    assert!(settle_until(|| core.peers().is_empty()).await, "their FIN waited for a pass");
    assert!(remote_sees_eof(&theirs));
    assert!(start.elapsed() < PASS);
}

/// D43: their FIN alone is no hang-up. While our queue cannot flush, no `SHUT_WR` is sent and
/// the peer lingers on to its deadline.
#[tokio::test(start_paused = true)]
async fn their_fin_alone_does_not_end_the_linger() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    ours.set_send_budget(Some(0));
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    core.push(&peer, OutMsg::new(CommandString::from_static("ping"), vec![0; 8]));
    settle().await;
    core.disconnect(peer.id(), Why::Processor("test"));
    settle().await;

    theirs.shutdown_write().unwrap();
    settle().await;
    assert!(peer.linger_until().is_some(), "their FIN did not wake the sweep");
    assert!(core.peer(peer.id()).is_some(), "their FIN alone ended the linger");
    assert!(!remote_sees_eof(&theirs));
    run_until(|| core.peers().is_empty()).await;
}

/// D43: bytes reaching a lingering peer make its socket readable: our side is shut at once,
/// and the bytes are left to the close at the linger's end.
#[tokio::test(start_paused = true)]
async fn unread_bytes_shut_our_side_at_once() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach(&core, ours, [10, 0, 0, 1]);
    settle().await;
    core.disconnect(peer.id(), Why::Processor("test"));
    settle().await;

    theirs.inject(&[0; 24]);
    assert!(settle_until(|| remote_sees_eof(&theirs)).await, "no FIN before the next pass");
    assert!(core.peer(peer.id()).is_some());
    assert_eq!(theirs.in_flight(), 24);
    run_until(|| core.peers().is_empty()).await;
}

/// m11: an outbound V2 connection that closes before the peer sent a byte queues a V1 retry
/// (Core's `m_reconnections`), unless the host turned `v1_retry` off (SPV, D45).
#[tokio::test(start_paused = true)]
async fn a_v2_close_before_any_byte_queues_a_v1_retry_unless_off() {
    for on in [true, false] {
        let core = core_with(Default::default(), |cfg| cfg.v1_retry = on);
        let (ours, theirs) = MemSocket::pair();
        attach_with(&core, ours, [10, 0, 0, 1], |a| a.use_v2 = true);
        run_until(|| !theirs.drain().is_empty()).await;
        theirs.close();
        run_until(|| core.peers().is_empty()).await;
        let retry = core.take_reconnection();
        assert_eq!(retry.is_some(), on);
        if let Some(r) = retry {
            assert!(!r.use_v2);
        }
    }
}

/// An outbound V2 connection whose far end stays silent after our key would be retried as V1.
#[tokio::test(start_paused = true)]
async fn should_reconnect_v1_after_a_silent_v2_peer() {
    let core = core();
    let (ours, _theirs) = MemSocket::pair();
    let peer = attach_with(&core, ours.clone(), [10, 0, 0, 1], |a| a.use_v2 = true);
    run_until(|| ours.in_flight() >= 24).await;
    assert!(peer.should_reconnect_v1());
}

/// Once the far end sends any key bytes, the connection is no longer a V1 retry.
#[tokio::test(start_paused = true)]
async fn no_v1_retry_once_key_bytes_arrive() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    let peer = attach_with(&core, ours.clone(), [10, 0, 0, 1], |a| a.use_v2 = true);
    run_until(|| ours.in_flight() >= 24).await;
    assert!(peer.should_reconnect_v1(), "silent before their bytes");
    theirs.inject(&[1; 10]);
    run_until(|| peer.recv_bytes() == 10).await;
    assert!(core.peer(peer.id()).is_some());
    assert!(!peer.should_reconnect_v1());
}

/// An inbound V2 connection is never retried as V1.
#[tokio::test(start_paused = true)]
async fn no_v1_retry_for_inbound() {
    let core = core();
    let (ours, _theirs) = MemSocket::pair();
    let peer = attach_with(&core, ours, [10, 0, 0, 1], |a| {
        a.conn_type = ConnectionType::Inbound;
        a.use_v2 = true;
    });
    settle().await;
    assert!(core.peer(peer.id()).is_some());
    assert!(!peer.should_reconnect_v1());
}

/// BL-1039: an outbound V2 peer whose remote accepts and closes at once (TCP FIN, e.g. a banned
/// peer) still writes its ElligatorSwift key before reading EOF, matching Core's
/// send-before-receive order in `SocketHandlerConnected`, so `should_reconnect_v1` queues a V1
/// retry.
// Core: v24.0.2 src/net.cpp:1661-1676 V2Transport::ShouldReconnectV1; :2517-2559 SocketHandlerConnected
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v2_peer_that_accepts_and_closes_at_once_queues_a_v1_retry() {
    let core = core();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let dest = format!("127.0.0.1:{port}");
    core.open(OpenRequest {
        target: Target::Dest(dest.clone()),
        conn_type: ConnectionType::Manual,
        count_failure: false,
        grant: None,
        use_v2: true,
        masternode: false,
        masternode_probe: false,
    })
    .await
    .unwrap();
    acceptor.await.unwrap();
    run_until(|| core.peers().is_empty()).await;
    // The sweep publishes the table before it queues the retry; another worker sees the gap.
    let mut retry = None;
    run_until(|| {
        retry = core.take_reconnection();
        retry.is_some()
    })
    .await;
    let retry = retry.expect("outbound v2 close should queue a v1 retry");
    assert!(!retry.use_v2);
    assert_eq!(retry.target, Target::Dest(dest));
    assert_eq!(retry.conn_type, ConnectionType::Manual);
    core.shutdown().await;
}

/// BL-1039: when a peer's FIN is already readable before the writer runs, an outbound V2
/// connection still writes its handshake key before the reader closes the socket and queues a V1
/// retry; V1 outbound and V2 inbound responders still close without queueing a retry.
// Core: v24.0.2 src/net.cpp:1661-1676, :2517-2559
#[tokio::test(start_paused = true)]
async fn a_v2_peer_whose_fin_arrives_before_first_write_still_retries_v1() {
    let core = core();
    let (ours, theirs) = MemSocket::pair();
    theirs.shutdown_write().unwrap();
    attach_with(&core, ours, [10, 0, 0, 1], |a| a.use_v2 = true);
    run_until(|| core.peers().is_empty()).await;
    assert!(theirs.drain().len() >= 64, "initiator must send its 64-byte key before reading EOF");
    let retry = core.take_reconnection().expect("outbound v2 peer should retry with v1");
    assert!(!retry.use_v2);

    // V1 outbound and V2 inbound responders do not retry with V1.
    for (conn_type, use_v2) in
        [(ConnectionType::OutboundFullRelay, false), (ConnectionType::Inbound, true)]
    {
        let (ours, theirs) = MemSocket::pair();
        theirs.shutdown_write().unwrap();
        attach_with(&core, ours, [10, 0, 0, 2], |a| {
            a.conn_type = conn_type;
            a.use_v2 = use_v2;
        });
        run_until(|| core.peers().is_empty()).await;
        assert!(core.take_reconnection().is_none(), "{conn_type:?} use_v2={use_v2}");
    }
}
