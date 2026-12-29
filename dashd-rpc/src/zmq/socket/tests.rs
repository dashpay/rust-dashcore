use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::*;

const TIMEOUT: Duration = Duration::from_secs(30);

trait Conn: Read + Write {
    fn timeout(&self, timeout: Duration);
}

impl Conn for TcpStream {
    fn timeout(&self, timeout: Duration) {
        self.set_read_timeout(Some(timeout)).unwrap();
    }
}

#[cfg(unix)]
impl Conn for std::os::unix::net::UnixStream {
    fn timeout(&self, timeout: Duration) {
        self.set_read_timeout(Some(timeout)).unwrap();
    }
}

/// A SUB peer written from RFC 23/ZMTP and RFC 29/PUBSUB, as libzmq 4.3 behaves: a 3.1 greeting
/// with NULL, READY with `Socket-Type: SUB`, and each subscription as a message `0x01` + prefix.
struct Sub {
    stream: Box<dyn Conn>,
}

impl Sub {
    fn handshake(stream: impl Conn + 'static, subscriptions: &[&[u8]]) -> Self {
        stream.timeout(TIMEOUT);
        let mut out = vec![0xFF, 0, 0, 0, 0, 0, 0, 0, 1, 0x7F, 3, 1];
        out.extend(b"NULL");
        out.extend([0; 48]);
        let mut ready = b"\x05READY\x0bSocket-Type".to_vec();
        ready.extend(3u32.to_be_bytes());
        ready.extend(b"SUB");
        out.extend([0x04, ready.len() as u8]);
        out.extend(ready);
        for s in subscriptions {
            out.extend([0x00, s.len() as u8 + 1, 0x01]);
            out.extend(*s);
        }
        let mut sub = Self {
            stream: Box::new(stream),
        };
        sub.stream.write_all(&out).unwrap();
        let mut greeting = [0; 64];
        sub.stream.read_exact(&mut greeting).unwrap();
        assert_eq!((greeting[0], greeting[9], greeting[10]), (0xFF, 0x7F, 3));
        assert_eq!(&greeting[12..17], b"NULL\0");
        let (flags, body) = sub.frame().unwrap();
        assert_eq!(flags, 0x04);
        assert!(body.starts_with(b"\x05READY\x0bSocket-Type\0\0\0\x03PUB"));
        sub
    }

    /// RFC 23 §"Framing": flags, a 1-byte or (LONG) 8-byte big-endian size, the body.
    fn frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut flags = [0];
        self.stream.read_exact(&mut flags)?;
        let len = if flags[0] & 0x02 != 0 {
            let mut size = [0; 8];
            self.stream.read_exact(&mut size)?;
            u64::from_be_bytes(size) as usize
        } else {
            let mut size = [0];
            self.stream.read_exact(&mut size)?;
            usize::from(size[0])
        };
        let mut body = vec![0; len];
        self.stream.read_exact(&mut body)?;
        Ok((flags[0], body))
    }

    /// The next multipart message, skipping commands.
    fn recv(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut parts = Vec::new();
        loop {
            let (flags, body) = self.frame()?;
            if flags & 0x04 != 0 {
                continue;
            }
            parts.push(body);
            if flags & 0x01 == 0 {
                return Ok(parts);
            }
        }
    }

    fn quiet(&mut self) -> bool {
        self.stream.timeout(Duration::from_millis(300));
        let quiet = matches!(
            self.recv().map_err(|e| e.kind()),
            Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        );
        self.stream.timeout(TIMEOUT);
        quiet
    }
}

fn tcp(addr: SocketAddr, subscriptions: &[&[u8]]) -> Sub {
    Sub::handshake(TcpStream::connect(addr).unwrap(), subscriptions)
}

/// A subscriber whose receive buffer is the kernel's smallest, so that one that never reads
/// backs messages up into its queue soon.
fn stuck(addr: SocketAddr, subscriptions: &[&[u8]]) -> Sub {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(&addr.into()).unwrap();
    Sub::handshake(TcpStream::from(socket), subscriptions)
}

/// Publishes on `topic` until `sub` receives it, so that its subscription is in place, then
/// reads up to a marker so that no sync message is left.
fn sync(ctx: &PubContext, socket: &PubSocket, sub: &mut Sub, topic: &[u8]) {
    let deadline = Instant::now() + TIMEOUT;
    sub.stream.timeout(Duration::from_millis(50));
    loop {
        assert!(Instant::now() < deadline, "the subscription never arrived");
        assert_eq!(ctx.publish(socket, topic, b"sync", 0), Publish::Accepted);
        match sub.recv() {
            Ok(_) => break,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => panic!("{e}"),
        }
    }
    sub.stream.timeout(TIMEOUT);
    assert_eq!(ctx.publish(socket, topic, b"synced", 0), Publish::Accepted);
    while sub.recv().unwrap()[1] != b"synced" {}
}

fn refused(addr: SocketAddr) -> bool {
    TcpStream::connect(addr).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
}

fn round_trip(address: &str) {
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind(address, 1000).unwrap();
    assert_eq!(socket.hwm(), 1000);
    let mut sub = tcp(socket.local_addr().unwrap(), &[b"hash"]);
    sync(&ctx, &socket, &mut sub, b"hashblock");
    let long = vec![0x5A; 300];
    assert_eq!(ctx.publish(&socket, b"rawtx", b"filtered", 1), Publish::Accepted);
    assert_eq!(ctx.publish(&socket, b"hashtx", b"body", 0x0403_0201), Publish::Accepted);
    assert_eq!(ctx.publish(&socket, b"hashblock", &long, u32::MAX), Publish::Accepted);
    assert_eq!(sub.recv().unwrap(), [&b"hashtx"[..], b"body", &[1, 2, 3, 4]]);
    assert_eq!(sub.recv().unwrap(), [&b"hashblock"[..], &long, &[0xFF; 4]]);
    assert!(sub.quiet());
    assert_eq!(socket.drops(), Drops::default());
    ctx.stop();
}

#[test]
fn tcp_ipv4_round_trip_filters_and_frames() {
    round_trip("tcp://127.0.0.1:0");
}

#[test]
fn tcp_ipv6_round_trip() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    round_trip("tcp://[::1]:0");
}

#[cfg(unix)]
#[test]
fn ipc_round_trip_replaces_a_file_and_leaves_it_at_close() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pub.sock");
    std::fs::write(&path, b"stale").unwrap();
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind(&format!("ipc://{}", path.display()), 10).unwrap();
    assert_eq!(socket.local_addr(), None);
    let connect = || std::os::unix::net::UnixStream::connect(&path);
    let mut sub = Sub::handshake(connect().unwrap(), &[b""]);
    sync(&ctx, &socket, &mut sub, b"sequence");
    assert_eq!(ctx.publish(&socket, b"sequence", b"\x01C", 9), Publish::Accepted);
    assert_eq!(sub.recv().unwrap(), [&b"sequence"[..], b"\x01C", &9u32.to_le_bytes()]);
    ctx.release(socket);
    assert!(path.exists());
    assert_eq!(connect().unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    let dir_path = dir.path().join("taken");
    std::fs::create_dir(&dir_path).unwrap();
    assert!(ctx.bind(&format!("ipc://{}", dir_path.display()), 10).is_err());
}

#[test]
fn same_string_shares_the_socket_and_another_spelling_fails() {
    let ctx = PubContext::start().unwrap();
    let first = ctx.bind("tcp://127.0.0.1:0", 5).unwrap();
    let second = ctx.bind("tcp://127.0.0.1:0", 9).unwrap();
    let addr = first.local_addr().unwrap();
    assert_eq!(second.local_addr(), Some(addr));
    assert_eq!(second.hwm(), 5);
    for spelling in [format!("tcp://127.0.0.1:{}", addr.port()), format!("tcp://*:{}", addr.port())]
    {
        let error = ctx.bind(&spelling, 5).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{spelling}");
    }
    let mut sub = tcp(addr, &[b""]);
    sync(&ctx, &second, &mut sub, b"hashtx");
    ctx.release(first);
    assert_eq!(ctx.publish(&second, b"hashtx", b"still", 2), Publish::Accepted);
    assert_eq!(sub.recv().unwrap()[1], b"still");
    ctx.release(second);
    assert!(refused(addr));
    assert_eq!(sub.recv().map_err(|e| e.kind()).unwrap_err(), io::ErrorKind::UnexpectedEof);
    ctx.bind(&format!("tcp://127.0.0.1:{}", addr.port()), 5).unwrap();
}

#[test]
fn endpoint_forms() {
    let ctx = PubContext::start().unwrap();
    for address in [
        "tcp://127.0.0.1",
        "tcp://127.0.0.1:",
        "tcp://127.0.0.1:+1",
        "tcp://127.0.0.1:65536",
        "tcp://127.0.0.1:1x",
        "tcp://127.0.0.1:00",
        "tcp://:0",
        "tcp://eth0:0",
        "udp://127.0.0.1:0",
        "ipc://",
        "ipc://*",
        "ipc://@abstract",
        "inproc://name",
    ] {
        assert!(ctx.bind(address, 1).is_err(), "{address}");
    }
    let any = ctx.bind("tcp://*:0", 1).unwrap().local_addr().unwrap();
    assert_eq!(any.ip(), IpAddr::from(Ipv4Addr::UNSPECIFIED));
    let name = ctx.bind("tcp://localhost:*", 1).unwrap().local_addr().unwrap();
    assert_eq!(name.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));
    let bracketed = ctx.bind("tcp://[127.0.0.1]:0", 1).unwrap().local_addr().unwrap();
    assert_eq!(bracketed.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));
    assert_eq!(ctx.bind("tcp://127.0.0.1:0", 0).unwrap().hwm(), UNLIMITED_HWM);
}

/// DEC-2249 condition 4: a subscriber that subscribes and then never reads costs the publisher
/// nothing. Every publish returns at once and is accepted, the stuck peer's copies past its HWM
/// are dropped and counted, and a reading peer receives every message in order.
#[test]
fn stuck_subscriber_never_stalls_the_publisher() {
    const HWM: usize = 64;
    const TOTAL: usize = 2048;
    const BATCH: usize = 32;
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind("tcp://127.0.0.1:0", HWM).unwrap();
    let addr = socket.local_addr().unwrap();
    let mut never_reads = stuck(addr, &[b""]);
    sync(&ctx, &socket, &mut never_reads, b"rawblock");
    let mut reader = tcp(addr, &[b"raw"]);
    sync(&ctx, &socket, &mut reader, b"rawblock");
    let body = vec![0xAB; 16 * 1024];
    let mut slowest = Duration::ZERO;
    for batch in 0..TOTAL / BATCH {
        let first = batch * BATCH;
        for sequence in first..first + BATCH {
            let start = Instant::now();
            let published = ctx.publish(&socket, b"rawblock", &body, sequence as u32);
            slowest = slowest.max(start.elapsed());
            assert_eq!(published, Publish::Accepted);
        }
        for sequence in first..first + BATCH {
            let message = reader.recv().unwrap();
            assert_eq!(message[1].len(), body.len());
            assert_eq!(message[2], (sequence as u32).to_le_bytes());
        }
    }
    let drops = socket.drops();
    assert_eq!(drops.queue, 0);
    assert!(drops.hwm > (TOTAL / 2) as u64, "{drops:?}");
    assert!(slowest < Duration::from_secs(2), "a publish took {slowest:?}");
    drop(never_reads);
    ctx.stop();
}

/// Stops the IO thread between two turns until the returned sender is dropped.
fn hold(ctx: &PubContext) -> Sender<()> {
    let (stopped, stands) = mpsc::channel();
    let (release, released) = mpsc::channel();
    ctx.command(Command::Hold(stopped, released)).unwrap();
    stands.recv_timeout(TIMEOUT).unwrap();
    release
}

/// A block's transactions come at once, more than the IO thread's queue holds: with SNDHWM 0 a
/// reading peer gets every one, as `publish` waits for room.
#[test]
fn a_burst_larger_than_the_queue_arrives_whole() {
    const TOTAL: u32 = PUBLISH_QUEUE as u32 + 100;
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind("tcp://127.0.0.1:0", 0).unwrap();
    let mut sub = tcp(socket.local_addr().unwrap(), &[b"rawtx"]);
    sync(&ctx, &socket, &mut sub, b"rawtx");
    let release = hold(&ctx);
    std::thread::scope(|scope| {
        let (full, filled) = mpsc::channel();
        let (ctx, socket) = (&ctx, &socket);
        scope.spawn(move || {
            for sequence in 0..TOTAL {
                if sequence as usize == PUBLISH_QUEUE {
                    full.send(()).unwrap();
                }
                assert_eq!(ctx.publish(socket, b"rawtx", b"tx", sequence), Publish::Accepted);
            }
        });
        filled.recv_timeout(TIMEOUT).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        drop(release);
        for sequence in 0..TOTAL {
            assert_eq!(sub.recv().unwrap()[2], sequence.to_le_bytes());
        }
    });
    assert_eq!(socket.drops(), Drops::default());
}

/// Messages past the SNDHWM that the IO thread takes in one turn are not dropped while the
/// connection takes them.
#[test]
fn a_burst_past_the_hwm_is_written_before_any_is_dropped() {
    const BURST: u32 = 64;
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind("tcp://127.0.0.1:0", 4).unwrap();
    let mut sub = tcp(socket.local_addr().unwrap(), &[b"hashtx"]);
    sync(&ctx, &socket, &mut sub, b"hashtx");
    let release = hold(&ctx);
    for sequence in 0..BURST {
        assert_eq!(ctx.publish(&socket, b"hashtx", b"txid", sequence), Publish::Accepted);
    }
    drop(release);
    for sequence in 0..BURST {
        assert_eq!(sub.recv().unwrap()[2], sequence.to_le_bytes());
    }
    assert_eq!(socket.drops(), Drops::default());
}

/// Every message the stuck peer's queue had no room for is counted once: what it reads later and
/// the drops add up to what was published.
#[test]
fn hwm_drops_are_counted_per_peer() {
    const HWM: usize = 8;
    const TOTAL: u32 = 256;
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind("tcp://127.0.0.1:0", HWM).unwrap();
    let addr = socket.local_addr().unwrap();
    let mut slow = stuck(addr, &[b"big"]);
    sync(&ctx, &socket, &mut slow, b"big");
    let mut marker = tcp(addr, &[b"end"]);
    sync(&ctx, &socket, &mut marker, b"end");
    let body = vec![0xCD; 64 * 1024];
    for sequence in 0..TOTAL {
        assert_eq!(ctx.publish(&socket, b"big", &body, sequence), Publish::Accepted);
    }
    assert_eq!(ctx.publish(&socket, b"end", b"", 0), Publish::Accepted);
    assert_eq!(marker.recv().unwrap()[0], b"end");
    let drops = socket.drops();
    assert_eq!(drops.queue, 0);
    assert!(drops.hwm > 0 && drops.hwm <= u64::from(TOTAL) - HWM as u64, "{drops:?}");
    let mut last = None;
    for _ in 0..u64::from(TOTAL) - drops.hwm {
        let message = slow.recv().unwrap();
        let sequence = u32::from_le_bytes(message[2][..].try_into().unwrap());
        assert!(last < Some(sequence));
        last = Some(sequence);
    }
    assert!(slow.quiet());
    assert_eq!(socket.drops(), drops);
    ctx.stop();
}

#[test]
fn stop_drops_queued_messages_and_closes_the_sockets() {
    let ctx = PubContext::start().unwrap();
    let socket = ctx.bind("tcp://127.0.0.1:0", 1000).unwrap();
    let addr = socket.local_addr().unwrap();
    let mut slow = stuck(addr, &[b""]);
    sync(&ctx, &socket, &mut slow, b"rawtx");
    let body = vec![0xEF; 64 * 1024];
    for sequence in 0..500 {
        assert_eq!(ctx.publish(&socket, b"rawtx", &body, sequence), Publish::Accepted);
    }
    let (sent, stopped) = mpsc::channel();
    std::thread::spawn(move || {
        ctx.stop();
        sent.send(ctx).unwrap();
    });
    let ctx = stopped.recv_timeout(TIMEOUT).expect("stop hung");
    assert!(refused(addr));
    let mut read = 0;
    let mut buf = vec![0; 1 << 16];
    loop {
        match slow.stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) => panic!("{e}"),
        }
    }
    assert!(read < 500 * body.len(), "{read}");
    assert_eq!(ctx.publish(&socket, b"rawtx", b"late", 0), Publish::Dropped);
    assert_eq!(socket.drops().queue, 1);
    assert!(ctx.bind("tcp://127.0.0.1:0", 1).is_err());
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept");
        std::fs::write(&path, b"kept").unwrap();
        assert!(ctx.bind(&format!("ipc://{}", path.display()), 1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"kept");
    }
}
