//! ZQ1-10 on the whole node: the `-zmqpub*` options and `getzmqnotifications`, a mined block's
//! `hashblock` and `rawblock` over loopback to a SUB peer, a subscriber that never reads while
//! validation keeps advancing (DEC-2249 (4)), and shutdown's unregister after the final flush
//! (DEC-2249 (5)).
// Core: v24.0.3 src/init.cpp:471-476, :1618-1619, :1952-1957; src/zmq/zmqrpc.cpp:21-57

use std::net::{SocketAddr, TcpStream};

use super::*;

#[path = "../../../tests/zmtp/mod.rs"]
mod zmtp;

use zmtp::Sub;

const WAIT: Duration = Duration::from_secs(60);

/// A free loopback endpoint: its `tcp://` address and its socket address.
fn endpoint() -> (String, SocketAddr) {
    let port = node_test_ports::free_port();
    (format!("tcp://127.0.0.1:{port}"), SocketAddr::from(([127, 0, 0, 1], port)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn zmq_node(dir: &Path, argv: &[String]) -> Node {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    settled_with(dir, &argv).0
}

fn notifications(node: &Node, dir: &Path) -> String {
    let table = command_table(node, dir);
    crate::chain::tests::rpc(&table, "getzmqnotifications", "[]").expect("getzmqnotifications")
}

/// Mines until `sub` receives a message, so its subscriptions are in place, then reads until it
/// is quiet.
fn sync(node: &Node, dir: &Path, sub: &mut Sub) {
    let deadline = Instant::now() + WAIT;
    sub.set_timeout(Duration::from_millis(500));
    while sub.recv().is_err() {
        assert!(Instant::now() < deadline, "the subscriptions never arrived");
        generate(node, dir, 1);
    }
    while sub.recv().is_ok() {}
    sub.set_timeout(WAIT);
}

/// The options start the node, and `getzmqnotifications` lists each notifier by type, then
/// argument order, with its own HWM; with no `-zmqpub*`, or one that does not bind, it lists none
/// and the node runs (Core's #17185).
#[test]
fn the_zmq_options_start_the_node_and_getzmqnotifications_lists_them_in_cores_order() {
    let (a, _) = endpoint();
    let (b, _) = endpoint();
    let dir = tempfile::tempdir().unwrap();
    let argv = [
        format!("-zmqpubrawtx={a}"),
        "-zmqpubrawtxhwm=5".to_owned(),
        format!("-zmqpubhashblock={b}"),
        format!("-zmqpubhashblock={a}"),
    ];
    let mut node = zmq_node(dir.path(), &argv);
    assert_eq!(
        notifications(&node, dir.path()),
        format!(
            r#"[{{"type":"pubhashblock","address":"{b}","hwm":1000}},{{"type":"pubhashblock","address":"{a}","hwm":1000}},{{"type":"pubrawtx","address":"{a}","hwm":5}}]"#
        )
    );
    node.interrupt();
    node.shutdown();
    assert_eq!(node.exit_status(), 0);

    for argv in [vec![], vec!["-zmqpubrawtx=foo".to_owned(), "-zmqpubhashtx=bar".to_owned()]] {
        let dir = tempfile::tempdir().unwrap();
        let mut node = zmq_node(dir.path(), &argv);
        assert!(node.zmq.is_none(), "{argv:?}");
        assert_eq!(notifications(&node, dir.path()), "[]", "{argv:?}");
        assert_eq!(generate(&node, dir.path(), 1).len(), 1, "{argv:?}");
        node.interrupt();
        node.shutdown();
        assert_eq!(node.exit_status(), 0, "{argv:?}");
    }
}

/// A mined block reaches a SUB peer as `hashblock`, its hash in display order, then `rawblock`,
/// the bytes stored in the block files, each with its notifier's next sequence number.
// Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:244-253, :328-343
#[test]
fn a_mined_block_publishes_its_hash_and_its_stored_bytes() {
    let (addr, socket) = endpoint();
    let dir = tempfile::tempdir().unwrap();
    let mut node = zmq_node(
        dir.path(),
        &[format!("-zmqpubhashblock={addr}"), format!("-zmqpubrawblock={addr}")],
    );
    let mut sub = Sub::connect(socket, &["hashblock", "rawblock"], WAIT);
    sync(&node, dir.path(), &mut sub);
    let mined = generate(&node, dir.path(), 2);
    let mut last = None;
    for hash in &mined {
        let (topic, body, hash_seq) = sub.recv().unwrap();
        assert_eq!((topic.as_str(), hex(&body)), ("hashblock", hash.clone()));
        let (topic, body, raw_seq) = sub.recv().unwrap();
        assert_eq!(topic, "rawblock");
        let stored = node.rpc_chain.chainman().expect("attached");
        let stored = stored.read_block_bytes(&hash.parse().unwrap()).expect("stored");
        assert_eq!(body, stored, "{hash}");
        assert_eq!(hash_seq, raw_seq);
        assert!(last.is_none_or(|last| hash_seq == last + 1));
        last = Some(hash_seq);
    }
    node.interrupt();
    node.shutdown();
    assert_eq!(node.exit_status(), 0);
}

/// A connection to `addr` with a receive buffer of a few KiB: the kernel's default grows, on some
/// machines to more than a test sends.
fn small_receiver(addr: SocketAddr) -> TcpStream {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build().unwrap();
    let stream = runtime.block_on(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.expect("the PUB socket listens")
    });
    let stream = stream.into_std().unwrap();
    stream.set_nonblocking(false).unwrap();
    stream
}

/// DEC-2249 (4): a subscriber that subscribed and never reads fills its socket buffers and its
/// HWM, whose overflow is dropped, while `generatetoaddress` keeps connecting blocks within the
/// deadline: at least `BLOCKS`, and more where the publisher's socket buffer takes them all.
/// 64 `rawblock` notifiers share the socket, whose HWM is `hashblock`'s 8, so that
/// each block queues 65 messages for the stuck peer.
#[test]
fn a_subscriber_that_never_reads_never_holds_validation() {
    const BLOCKS: u32 = 300;
    const DEADLINE: Duration = Duration::from_secs(300);
    let (addr, socket) = endpoint();
    let dir = tempfile::tempdir().unwrap();
    let mut argv = vec![format!("-zmqpubhashblock={addr}"), "-zmqpubhashblockhwm=8".to_owned()];
    argv.extend((0..64).map(|_| format!("-zmqpubrawblock={addr}")));
    let mut node = zmq_node(dir.path(), &argv);
    let mut stuck = Sub::over(small_receiver(socket), &[""], WAIT);
    sync(&node, dir.path(), &mut stuck);
    let height = |node: &Node| node.rpc_chain.published().expect("attached").height();
    let start = height(&node);
    let started = Instant::now();
    let drops = |node: &Node| node.zmq.as_ref().expect("created").drops(&addr);
    let mut blocks = 0;
    while blocks < BLOCKS || (drops(&node).hwm == 0 && started.elapsed() < DEADLINE) {
        assert_eq!(generate(&node, dir.path(), 50).len(), 50);
        blocks += 50;
    }
    let (took, drops) = (started.elapsed(), drops(&node));
    assert_eq!(height(&node), start + i32::try_from(blocks).unwrap());
    assert!(drops.hwm > 0, "the stuck peer's HWM never filled: {drops:?} after {blocks} blocks");
    assert!(took < DEADLINE, "{blocks} blocks took {took:?}");
    let interface = Arc::clone(node.rpc_chain.zmq().get().expect("set at step 6"));
    drop(stuck);
    node.interrupt();
    node.shutdown();
    assert_eq!(node.exit_status(), 0);
    assert_eq!(interface.backlog().jobs, 0);
    assert_eq!(interface.notifiers().len(), 65, "every block read succeeded");
}

/// Records, at each `ChainStateFlushed`, whether the ZMQ listener is registered.
struct FlushSeen {
    signals: ValidationSignals,
    zmq: Arc<dyn ValidationInterface>,
    seen: Arc<Mutex<Vec<&'static str>>>,
}

impl ValidationInterface for FlushSeen {
    fn chain_state_flushed(&self, _: &[BlockHash]) {
        let registered = self.signals.is_registered(&self.zmq);
        self.seen.lock().unwrap().push(if registered {
            "flushed, zmq registered"
        } else {
            "flushed, zmq unregistered"
        });
    }
}

/// DEC-2249 (5): shutdown unregisters the interface after both flushes and after the first
/// flush's `ChainStateFlushed` ran in `FlushBackgroundCallbacks`. The subscriber reads every
/// block's `hashblock` before shutdown, then only the socket's close.
// Core: v24.0.3 src/init.cpp:379-391, :449-455, :471-476
#[test]
fn shutdown_unregisters_after_the_final_flush_and_publishes_nothing_after() {
    let (addr, socket) = endpoint();
    let dir = tempfile::tempdir().unwrap();
    let mut node = zmq_node(dir.path(), &[format!("-zmqpubhashblock={addr}")]);
    let mut sub = Sub::connect(socket, &["hashblock"], WAIT);
    sync(&node, dir.path(), &mut sub);
    let signals = node.steps.chain().unwrap().signals().clone();
    let zmq = node.zmq.as_ref().expect("created").listener();
    let interface = Arc::clone(node.rpc_chain.zmq().get().expect("set at step 6"));
    assert!(signals.is_registered(&zmq));
    // W's flush from `sync` is queued only at V's next flush-side call (coinstats.rs:368-372).
    let table = command_table(&node, dir.path());
    for method in ["gettxoutsetinfo", "syncwithvalidationinterfacequeue"] {
        crate::chain::tests::rpc(&table, method, "[]").expect(method);
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    signals.register(Arc::new(FlushSeen {
        signals: signals.clone(),
        zmq: Arc::clone(&zmq),
        seen: Arc::clone(&seen),
    }));
    let (record, probe_signals, probe_zmq) = (Arc::clone(&seen), signals.clone(), Arc::clone(&zmq));
    node.steps.probe = Some(Box::new(move |point| {
        if let Point::Flush {
            ..
        } = point
        {
            let registered = probe_signals.is_registered(&probe_zmq);
            record.lock().unwrap().push(if registered {
                "flush, zmq registered"
            } else {
                "flush, zmq unregistered"
            });
        }
    }));
    let mined = generate(&node, dir.path(), 3);
    for hash in &mined {
        let (topic, body, _) = sub.recv().unwrap();
        assert_eq!((topic.as_str(), hex(&body)), ("hashblock", hash.clone()));
    }
    node.interrupt();
    node.shutdown();
    assert_eq!(node.exit_status(), 0);
    assert_eq!(
        *seen.lock().unwrap(),
        ["flush, zmq registered", "flushed, zmq registered", "flush, zmq registered"]
    );
    assert!(!signals.is_registered(&zmq), "unregistered at shutdown");
    assert!(node.zmq.is_none());
    assert_eq!(interface.backlog().jobs, 0, "the publisher sent its queue before it ended");
    match sub.recv() {
        Ok((topic, body, _)) => panic!("published after the unregister: {topic} {}", hex(&body)),
        Err(e) => {
            use std::io::ErrorKind::{ConnectionReset, UnexpectedEof};
            assert!(matches!(e.kind(), UnexpectedEof | ConnectionReset), "closed: {e}");
        }
    }
}
