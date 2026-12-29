//! rdashd's PUB sockets, as libzmq 4.3 runs the ones Core configures (`zmqpublishnotifier.cpp`):
//! one IO thread accepts SUB peers on every bound endpoint and fans messages out over [`Peer`].
//! Callers only enqueue, and wait at most for the IO thread, which waits for no peer, so a slow or
//! dead subscriber never stalls one. A peer holds at most the socket's SNDHWM whole messages past
//! those its connection took, and a message for a full peer is dropped for it alone (RFC 29 §"The
//! PUB Socket Type"). Closing drops every queued message (Core's `ZMQ_LINGER` 0).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use mio::event::Source;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use super::codec::MAX_HEADER;
use super::{Peer, State, encode_notification};

/// The most messages waiting between [`PubContext::publish`] and the IO thread, over every
/// socket; a publish beyond it waits for the IO thread. The whole backlog is at most this plus
/// the sum of every peer's SNDHWM messages, each stored once however many peers share it; peers
/// are bounded only by the file-descriptor limit, as in libzmq.
pub const PUBLISH_QUEUE: usize = 4096;

/// libzmq's no-limit SNDHWM of 0 becomes this, so that a stuck peer's backlog stays bounded.
pub const UNLIMITED_HWM: usize = 100_000;

/// libzmq's `ZMQ_BACKLOG` default.
const BACKLOG: i32 = 100;

/// Reads of one peer per turn of the IO thread, so that a peer that keeps sending cannot hold it
/// (libzmq reads one batch per event).
const READS: usize = 16;

const WAKE: Token = Token(usize::MAX);
/// Listener tokens are socket ids, counted from 0; peer tokens count from here, never reused.
const FIRST_PEER: usize = usize::MAX / 2;

/// A socket's drop counters. Messages a close or stop discards (linger 0) are not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drops {
    /// Messages [`PubContext::publish`] refused: the context had stopped.
    pub queue: u64,
    /// Copies of a message a peer did not take, holding SNDHWM messages already.
    pub hwm: u64,
}

/// What [`PubContext::publish`] did with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    /// Queued for the IO thread, which sends it to every peer that wants it and has room.
    Accepted,
    /// Dropped and counted in [`Drops::queue`].
    Dropped,
}

#[derive(Debug)]
struct Shared {
    id: usize,
    address: String,
    hwm: usize,
    local_addr: Option<SocketAddr>,
    queue_drops: AtomicU64,
    hwm_drops: AtomicU64,
}

/// One user's share of a bound socket, from [`PubContext::bind`].
#[derive(Debug)]
pub struct PubSocket(Arc<Shared>);

impl PubSocket {
    /// The socket's SNDHWM in messages per peer: its creator's.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:184-193
    pub fn hwm(&self) -> usize {
        self.0.hwm
    }

    /// The bound TCP address, with the port chosen for a `0` or `*` port.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.0.local_addr
    }

    /// The socket's drops so far, over every user of it.
    pub fn drops(&self) -> Drops {
        Drops {
            queue: self.0.queue_drops.load(Ordering::Relaxed),
            hwm: self.0.hwm_drops.load(Ordering::Relaxed),
        }
    }
}

enum Listener {
    Tcp(mio::net::TcpListener),
    #[cfg(unix)]
    Unix(mio::net::UnixListener),
}

trait Stream: Read + Write + Source + Send {}
impl<T: Read + Write + Source + Send> Stream for T {}

impl Listener {
    /// An accepted connection, `None` if it cannot be set up: TCP keepalive on, as Core sets
    /// (`zmqpublishnotifier.cpp:155-160`), and Nagle off, as libzmq does.
    fn accept(&self) -> io::Result<Option<Box<dyn Stream>>> {
        match self {
            Self::Tcp(listener) => {
                let (stream, _) = listener.accept()?;
                let tuned = SockRef::from(&stream).set_keepalive(true);
                let tuned = tuned.and_then(|()| stream.set_nodelay(true));
                Ok(tuned.ok().map(|()| Box::new(stream) as Box<dyn Stream>))
            }
            #[cfg(unix)]
            Self::Unix(listener) => Ok(Some(Box::new(listener.accept()?.0))),
        }
    }
}

enum Command {
    Open(usize, Listener),
    Close(usize, Sender<()>),
    Stop,
    /// Tells the first that the IO thread stands still, which it does until the second hangs up.
    #[cfg(test)]
    Hold(Sender<()>, Receiver<()>),
}

struct Message {
    socket: Arc<Shared>,
    topic: Box<[u8]>,
    bytes: Box<[u8]>,
}

/// Every PUB socket rdashd binds, and the IO thread serving them (Core's ZMQ context).
pub struct PubContext {
    /// Each bound address string's socket and its number of users.
    sockets: Mutex<HashMap<String, (Arc<Shared>, usize)>>,
    next: AtomicUsize,
    registry: Registry,
    waker: Waker,
    commands: Sender<Command>,
    messages: SyncSender<Message>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PubContext {
    /// Starts the IO thread, with no socket bound.
    pub fn start() -> io::Result<Self> {
        let poll = Poll::new()?;
        let registry = poll.registry().try_clone()?;
        let waker = Waker::new(poll.registry(), WAKE)?;
        let (commands, command_rx) = mpsc::channel();
        let (messages, message_rx) = mpsc::sync_channel(PUBLISH_QUEUE);
        let io = IoLoop {
            poll,
            commands: command_rx,
            messages: message_rx,
            listeners: HashMap::new(),
            conns: HashMap::new(),
            pending: BTreeSet::new(),
            next: FIRST_PEER,
        };
        let thread = std::thread::Builder::new().name("zmqpub".into()).spawn(move || io.run())?;
        Ok(Self {
            sockets: Mutex::default(),
            next: AtomicUsize::new(0),
            registry,
            waker,
            commands,
            messages,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Binds `address` with SNDHWM `hwm`, or shares the socket an earlier bind of the same
    /// string made, whose HWM stays.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:129-194
    pub fn bind(&self, address: &str, hwm: usize) -> io::Result<PubSocket> {
        let mut sockets = lock(&self.sockets);
        if let Some((shared, users)) = sockets.get_mut(address) {
            *users += 1;
            return Ok(PubSocket(Arc::clone(shared)));
        }
        if lock(&self.thread).is_none() {
            return Err(stopped());
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (listener, local_addr) = listen(address, &self.registry, Token(id))?;
        self.command(Command::Open(id, listener))?;
        let shared = Arc::new(Shared {
            id,
            address: address.to_owned(),
            hwm: Some(hwm).filter(|&hwm| hwm != 0).unwrap_or(UNLIMITED_HWM),
            local_addr,
            queue_drops: AtomicU64::new(0),
            hwm_drops: AtomicU64::new(0),
        });
        sockets.insert(address.to_owned(), (Arc::clone(&shared), 1));
        Ok(PubSocket(shared))
    }

    /// Gives `socket` up; the last user's release closes it, dropping its peers and their
    /// queued messages, before this returns.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:196-225
    pub fn release(&self, socket: PubSocket) {
        let mut sockets = lock(&self.sockets);
        let Some((shared, users)) = sockets.get_mut(&socket.0.address) else {
            return;
        };
        if !Arc::ptr_eq(shared, &socket.0) {
            return;
        }
        *users -= 1;
        if *users == 0 {
            sockets.remove(&socket.0.address);
            let (done, closed) = mpsc::channel();
            if self.command(Command::Close(socket.0.id, done)).is_ok() {
                let _ = closed.recv();
            }
        }
    }

    /// Queues Core's three-frame notification for every peer of `socket` subscribed to `topic`.
    /// With [`PUBLISH_QUEUE`] messages waiting it waits for the IO thread to take some.
    pub fn publish(&self, socket: &PubSocket, topic: &[u8], body: &[u8], sequence: u32) -> Publish {
        let mut bytes = Vec::with_capacity(3 * MAX_HEADER + topic.len() + body.len() + 4);
        encode_notification(&mut bytes, topic, body, sequence);
        let message = Message {
            socket: Arc::clone(&socket.0),
            topic: topic.into(),
            bytes: bytes.into(),
        };
        if self.messages.send(message).is_err() {
            socket.0.queue_drops.fetch_add(1, Ordering::Relaxed);
            return Publish::Dropped;
        }
        let _ = self.waker.wake();
        Publish::Accepted
    }

    /// Closes every socket, dropping queued messages, and joins the IO thread. Later binds fail
    /// and later publishes are dropped.
    pub fn stop(&self) {
        let thread = lock(&self.thread).take();
        if let Some(thread) = thread {
            let _ = self.command(Command::Stop);
            let _ = thread.join();
            lock(&self.sockets).clear();
        }
    }

    fn command(&self, command: Command) -> io::Result<()> {
        self.commands.send(command).map_err(|_| stopped())?;
        self.waker.wake()
    }
}

fn stopped() -> io::Error {
    io::Error::other("the ZMQ IO thread stopped")
}

impl Drop for PubContext {
    fn drop(&mut self) {
        self.stop();
    }
}

fn invalid(address: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, format!("unsupported ZMQ address {address}"))
}

/// Binds a listener the way libzmq 4.3 binds a PUB endpoint, and registers it as `token`:
/// - `tcp://<host>:<port>`: see [`tcp_address`]; `SO_REUSEADDR`, and an IPv6 socket takes
///   IPv4 too, as libzmq's with `ZMQ_IPV6` on.
/// - `ipc://<path>`: whatever is at the path is unlinked first, so a directory there fails the
///   bind; the file is left at close. libzmq's `*` and abstract (`@`) paths are refused.
fn listen(
    address: &str,
    registry: &Registry,
    token: Token,
) -> io::Result<(Listener, Option<SocketAddr>)> {
    if let Some(rest) = address.strip_prefix("tcp://") {
        let addr = tcp_address(address, rest)?;
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        socket.set_nonblocking(true)?;
        let mut listener = mio::net::TcpListener::from_std(TcpListener::from(socket));
        registry.register(&mut listener, token, Interest::READABLE)?;
        let local = listener.local_addr()?;
        return Ok((Listener::Tcp(listener), Some(local)));
    }
    #[cfg(unix)]
    if let Some(path) = address.strip_prefix("ipc://")
        && !(path.is_empty() || path == "*" || path.starts_with('@'))
    {
        let _ = std::fs::remove_file(path);
        let mut listener = mio::net::UnixListener::bind(path)?;
        registry.register(&mut listener, token, Interest::READABLE)?;
        return Ok((Listener::Unix(listener), None));
    }
    Err(invalid(address))
}

/// libzmq's TCP bind address (`tcp_address_t::resolve`) with Core's `ZMQ_IPV6`, which is on only
/// for an IPv6 literal (`IsZMQAddressIPV6`, `zmqpublishnotifier.cpp:116-127`). The host is `*`
/// (IPv4's any address), an IPv4 or IPv6 literal, bracketed or not, or a name, taking its first
/// IPv4 address; the port is `*` or decimal, and `*` and `0` take a free one.
fn tcp_address(address: &str, rest: &str) -> io::Result<SocketAddr> {
    let (host, port) = rest.rsplit_once(':').ok_or_else(|| invalid(address))?;
    let port = match port {
        "*" | "0" => 0,
        port if port.bytes().all(|b| b.is_ascii_digit()) => {
            port.parse().ok().filter(|&port| port != 0).ok_or_else(|| invalid(address))?
        }
        _ => return Err(invalid(address)),
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host == "*" {
        return Ok(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if host.is_empty() {
        return Err(invalid(address));
    }
    (host, port).to_socket_addrs()?.find(SocketAddr::is_ipv4).ok_or_else(|| {
        io::Error::new(ErrorKind::AddrNotAvailable, format!("{host} has no IPv4 address"))
    })
}

/// One accepted peer: its protocol state, the protocol bytes being written, and its queue of
/// whole messages, the first `sent` bytes of the front one written.
struct Conn {
    socket: usize,
    stream: Box<dyn Stream>,
    peer: Peer,
    proto: Vec<u8>,
    queue: VecDeque<Arc<Message>>,
    sent: usize,
    /// The last write would have blocked; a writable event follows once there is room.
    blocked: bool,
}

impl Conn {
    /// Reads at most [`READS`] buffers: `Ok(true)` when it stopped there with input maybe left,
    /// which edge-triggered readiness does not report again.
    fn read(&mut self) -> io::Result<bool> {
        let mut buf = [0; 4096];
        for _ in 0..READS {
            match self.stream.read(&mut buf) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.peer.feed(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
            if let State::Closed(reason) = self.peer.state() {
                return Err(io::Error::other(format!("{reason:?}")));
            }
        }
        Ok(true)
    }

    /// Writes until the socket would block or nothing is left. [`Peer::take_output`] is taken
    /// only between whole messages.
    fn flush(&mut self) -> io::Result<()> {
        self.blocked = false;
        loop {
            if self.sent == 0 && self.proto.is_empty() {
                self.proto = self.peer.take_output();
            }
            let proto = !self.proto.is_empty();
            let buf = match self.queue.front() {
                _ if proto => &self.proto[..],
                Some(message) => &message.bytes[self.sent..],
                None => return Ok(()),
            };
            let n = match self.stream.write(buf) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.blocked = true;
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if proto {
                self.proto.drain(..n);
            } else if n == buf.len() {
                self.queue.pop_front();
                self.sent = 0;
            } else {
                self.sent += n;
            }
        }
    }
}

struct IoLoop {
    poll: Poll,
    commands: Receiver<Command>,
    messages: Receiver<Message>,
    listeners: HashMap<usize, Listener>,
    conns: HashMap<usize, Conn>,
    /// Peers whose last read stopped at [`READS`].
    pending: BTreeSet<usize>,
    next: usize,
}

impl IoLoop {
    fn run(mut self) {
        let mut events = Events::with_capacity(256);
        loop {
            let timeout = (!self.pending.is_empty()).then_some(Duration::ZERO);
            if let Err(e) = self.poll.poll(&mut events, timeout)
                && e.kind() != ErrorKind::Interrupted
            {
                tracing::info!("ZMQ: event loop failed: {e}");
                return;
            }
            let mut touched = std::mem::take(&mut self.pending);
            for event in &events {
                match event.token() {
                    WAKE => {}
                    Token(id) if id < FIRST_PEER => self.accept(id),
                    Token(token) => self.drive(token),
                }
            }
            while let Ok(command) = self.commands.try_recv() {
                match command {
                    Command::Open(id, listener) => {
                        self.listeners.insert(id, listener);
                        self.accept(id);
                    }
                    Command::Close(id, done) => {
                        self.listeners.remove(&id);
                        self.conns.retain(|_, conn| conn.socket != id);
                        let _ = done.send(());
                    }
                    Command::Stop => return,
                    #[cfg(test)]
                    Command::Hold(holding, release) => {
                        let _ = holding.send(());
                        let _ = release.recv();
                    }
                }
            }
            let messages: Vec<_> = self.messages.try_iter().take(PUBLISH_QUEUE).collect();
            for message in messages {
                self.fan_out(Arc::new(message), &mut touched);
            }
            for token in touched {
                self.drive(token);
            }
        }
    }

    fn accept(&mut self, id: usize) {
        let Some(listener) = self.listeners.get(&id) else {
            return;
        };
        let mut failures = 0;
        loop {
            let mut stream = match listener.accept() {
                Ok(Some(stream)) => stream,
                Ok(None) => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) => {
                    tracing::debug!(target: "zmq", "ZMQ: cannot accept a connection: {e}");
                    failures += 1;
                    if failures > BACKLOG {
                        return;
                    }
                    continue;
                }
            };
            let token = self.next;
            self.next += 1;
            let interest = Interest::READABLE | Interest::WRITABLE;
            if self.poll.registry().register(&mut *stream, Token(token), interest).is_err() {
                continue;
            }
            let mut conn = Conn {
                socket: id,
                stream,
                peer: Peer::new(),
                proto: Vec::new(),
                queue: VecDeque::new(),
                sent: 0,
                blocked: false,
            };
            if conn.flush().is_ok() {
                self.conns.insert(token, conn);
            }
        }
    }

    /// Reads what peer `token` sent and writes what it has queued, dropping it and its queue on a
    /// close, an error or a protocol violation.
    fn drive(&mut self, token: usize) {
        let Some(conn) = self.conns.get_mut(&token) else {
            return;
        };
        match conn.read().and_then(|more| conn.flush().map(|()| more)) {
            Ok(true) => {
                self.pending.insert(token);
            }
            Ok(false) => {}
            Err(_) => {
                self.conns.remove(&token);
            }
        }
    }

    /// Queues `message` for each peer that wants it. A full queue is written out first, as far as
    /// the connection takes it, so a burst alone drops nothing.
    fn fan_out(&mut self, message: Arc<Message>, touched: &mut BTreeSet<usize>) {
        let socket = &message.socket;
        for (&token, conn) in &mut self.conns {
            if conn.socket != socket.id || !conn.peer.wants(&message.topic) {
                continue;
            }
            if conn.queue.len() >= socket.hwm && !conn.blocked && conn.flush().is_err() {
                // `drive` meets the error again and drops the peer.
                conn.blocked = true;
                touched.insert(token);
            }
            if conn.queue.len() >= socket.hwm {
                socket.hwm_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            conn.queue.push_back(Arc::clone(&message));
            touched.insert(token);
        }
    }
}

#[cfg(test)]
mod tests;
