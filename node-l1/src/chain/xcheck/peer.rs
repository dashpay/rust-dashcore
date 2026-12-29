//! The X-check's localhost test peer (O2b-5e0). It makes one inbound connection to the
//! X-check dashd and completes `version`/`verack`, then stays connected until dropped.
//!
//! Later slices push further messages on [`Peer::send`] and wait for a reply command with
//! [`Peer::wait_command`]. Both waits are bounded. A timeout or a closed socket is a harness
//! fault ([`PeerError`]): the caller records [`PeerError::evidence_line`] in the evidence
//! file. It is not a divergence between the two sides. After any fault the stream may be
//! partway through a frame, so the peer is unusable: drop it.
//!
//! The dashd this peer connects to listens on loopback. [`LISTEN_ARGS`] are appended after
//! the arguments [`crate::l3::dashd::Process`] already passes, so `-listen=1` wins over its
//! `-listen=0`. `-port` and `-rpcport` stay the ones that process picks.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashcore::Network;
use dashcore::consensus::encode::{self, Decodable};
use dashcore::hashes::sha256d;
use dashcore::network::Address;
use dashcore::network::constants::ServiceFlags;
use dashcore::network::message::{CommandString, MAX_MSG_SIZE, NetworkMessage, RawNetworkMessage};
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_network::VersionMessage;

/// Extra arguments for the dashd this peer connects to: listen on loopback, no outbound
/// peers. `-port` / `-rpcport` are not here; the X-check's process picks them.
pub const LISTEN_ARGS: &[&str] = &["-connect=0", "-listen=1", "-bind=127.0.0.1"];

/// A v1 frame's header: magic, command, payload length, checksum.
const HEADER_LEN: usize = 24;

/// What the peer calls itself.
pub const AGENT: &str = "/rdash-xcheck-peer:0.1/";

/// The ping after a delivery.
const PING_NONCE: u64 = 0x5146_434f_4d4d_4954;

/// What [`Peer::deliver`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivered {
    /// No `getdata` named the commitment within the bound, so nothing was sent; the link
    /// answered a ping.
    NotRequested,
    /// `qfcommit` sent after its `getdata`: whether dashd closed the link before the ping's pong.
    Processed {
        closed: bool,
    },
}

/// Why a peer wait failed. Every variant is a harness fault, never a divergence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerError {
    kind: FaultKind,
    /// What the peer was doing: `connect`, `version`, `verack`, or a reply command.
    waiting: String,
    detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultKind {
    Timeout,
    Closed,
    Io,
}

impl PeerError {
    fn timeout(waiting: &str) -> Self {
        Self {
            kind: FaultKind::Timeout,
            waiting: waiting.to_owned(),
            detail: String::new(),
        }
    }

    fn closed(waiting: &str) -> Self {
        Self {
            kind: FaultKind::Closed,
            waiting: waiting.to_owned(),
            detail: String::new(),
        }
    }

    fn io(waiting: &str, detail: impl std::fmt::Display) -> Self {
        Self {
            kind: FaultKind::Io,
            waiting: waiting.to_owned(),
            detail: detail.to_string(),
        }
    }

    /// Whether this is a timeout. The handshake tests distinguish it from a closed socket.
    pub fn is_timeout(&self) -> bool {
        self.kind == FaultKind::Timeout
    }

    /// The line a caller writes into the X-check evidence file: a harness fault, not a
    /// divergence between the two sides.
    pub fn evidence_line(&self) -> String {
        let kind = match self.kind {
            FaultKind::Timeout => "timeout",
            FaultKind::Closed => "closed",
            FaultKind::Io => "io",
        };
        if self.detail.is_empty() {
            format!("harness fault: {kind} while waiting for {}", self.waiting)
        } else {
            format!("harness fault: {kind} while waiting for {}: {}", self.waiting, self.detail)
        }
    }
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.evidence_line())
    }
}

impl std::error::Error for PeerError {}

/// One inbound connection to a dashd, after [`Peer::connect`]. Dropping it closes the socket.
pub struct Peer {
    stream: TcpStream,
    magic: u32,
    addr: SocketAddr,
}

impl Peer {
    /// Connect to `addr` within `timeout`.
    ///
    /// # Errors
    ///
    /// A timeout or any other connect failure, as a harness fault.
    pub fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self, PeerError> {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => Ok(Self {
                stream,
                magic: Network::Regtest.magic(),
                addr,
            }),
            Err(e) if is_timeout(&e) => Err(PeerError::timeout("connect")),
            Err(e) if is_closed(&e) => Err(PeerError::closed("connect")),
            Err(e) => Err(PeerError::io("connect", e)),
        }
    }

    /// The peer at our end of `stream`, on `network`.
    ///
    /// # Errors
    ///
    /// A socket without a remote address, as a harness fault.
    pub fn over(stream: TcpStream, network: Network) -> Result<Self, PeerError> {
        let addr = stream.peer_addr().map_err(|e| PeerError::io("connect", e))?;
        Ok(Self {
            stream,
            magic: network.magic(),
            addr,
        })
    }

    /// Our end's address, which an inbound peer goes by on the node.
    ///
    /// # Errors
    ///
    /// A socket without one, as a harness fault.
    pub fn local_addr(&self) -> Result<SocketAddr, PeerError> {
        self.stream.local_addr().map_err(|e| PeerError::io("connect", e))
    }

    /// `version` / `verack` with the remote, each wait bounded by `timeout`. Sends our
    /// `version`, waits for the remote's, sends `verack`, waits for the remote's. The socket
    /// stays open.
    ///
    /// # Errors
    ///
    /// A timeout or a closed socket on either wait, as a harness fault.
    pub fn handshake(&mut self, timeout: Duration) -> Result<(), PeerError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        self.handshake_as(ServiceFlags::NONE, now, AGENT, timeout)
    }

    /// [`handshake`](Self::handshake) as the peer `agent` with `services`, whose clock shows `time`.
    ///
    /// # Errors
    ///
    /// As for [`handshake`](Self::handshake).
    pub fn handshake_as(
        &mut self,
        services: ServiceFlags,
        time: i64,
        agent: &str,
        timeout: Duration,
    ) -> Result<(), PeerError> {
        self.send(our_version(self.addr, services, time, agent))?;
        let _remote = self.wait_command("version", timeout)?;
        self.send(NetworkMessage::Verack)?;
        let _ack = self.wait_command("verack", timeout)?;
        Ok(())
    }

    /// Send one message. Later slices use this for messages after the handshake.
    ///
    /// # Errors
    ///
    /// A write that fails, as a harness fault.
    pub fn send(&mut self, message: NetworkMessage) -> Result<(), PeerError> {
        let raw = RawNetworkMessage {
            magic: self.magic,
            payload: message,
        };
        let bytes = encode::serialize(&raw);
        self.stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| PeerError::io("send", e))?;
        match self.stream.write_all(&bytes) {
            Ok(()) => Ok(()),
            Err(e) if is_closed(&e) => Err(PeerError::closed("send")),
            Err(e) if is_timeout(&e) => Err(PeerError::timeout("send")),
            Err(e) => Err(PeerError::io("send", e)),
        }
    }

    /// QFCOMMIT as a peer asked for it (O2b-5 §3.1): `inv` of `hash` as a quorum final
    /// commitment, `qfcommit` with `payload` once a `getdata` names it within `bound`, then a
    /// ping, answered by its pong or by a close.
    ///
    /// # Errors
    ///
    /// A failed write, a frame that does not decode, a close before the `qfcommit`, or no pong
    /// within `bound`, as a harness fault.
    pub fn deliver(
        &mut self,
        hash: [u8; 32],
        payload: &[u8],
        bound: Duration,
    ) -> Result<Delivered, PeerError> {
        let inv = Inventory::QuorumFinalCommitment(sha256d::Hash::from_byte_array(hash));
        self.send(NetworkMessage::Inv(vec![inv]))?;
        let deadline = Instant::now() + bound;
        let requested = loop {
            match self.wait_command("getdata", deadline.saturating_duration_since(Instant::now())) {
                Ok(NetworkMessage::GetData(items)) if items.contains(&inv) => break true,
                Ok(_) => {}
                Err(e) if e.is_timeout() => break false,
                Err(e) => return Err(e),
            }
        };
        if requested {
            let command = CommandString::try_from_static("qfcommit")
                .map_err(|e| PeerError::io("qfcommit", e))?;
            self.send(NetworkMessage::Unknown {
                command,
                payload: payload.to_vec(),
            })?;
        }
        let pong = self.send(NetworkMessage::Ping(PING_NONCE)).and_then(|()| {
            loop {
                if let NetworkMessage::Pong(PING_NONCE) = self.wait_command("pong", bound)? {
                    return Ok(());
                }
            }
        });
        match pong {
            Ok(()) if requested => Ok(Delivered::Processed {
                closed: false,
            }),
            Ok(()) => Ok(Delivered::NotRequested),
            Err(e) if requested && e.kind == FaultKind::Closed => Ok(Delivered::Processed {
                closed: true,
            }),
            Err(e) => Err(e),
        }
    }

    /// A ping answered by its pong, then `payload` pushed unasked as `command`, then a ping:
    /// whether dashd closed the link before the second pong. The first pong shows dashd has
    /// processed our `verack`, which its normal queue holds ahead of that ping; an `isdlock`
    /// takes the priority queue and, read before `verack`, is dropped unscored. A failed write or
    /// no pong within [`super::ISLOCK_BOUND`] is a harness fault.
    // Core: src/net.h:2076-2092, src/net.cpp:4844, src/net_processing.cpp:4381-4384 at v24.0.0
    pub fn push(&mut self, command: &'static str, payload: &[u8]) -> Result<bool, PeerError> {
        self.pinged()?;
        self.tell(command, payload, None)
    }

    /// `payload` as `command`, then the remote's `reply` to it if it has one, then a ping: whether
    /// the remote closed the link before the pong.
    ///
    /// # Errors
    ///
    /// No `reply` or no pong within [`super::ISLOCK_BOUND`], as a harness fault.
    pub fn tell(
        &mut self,
        command: &'static str,
        payload: &[u8],
        reply: Option<&str>,
    ) -> Result<bool, PeerError> {
        let command =
            CommandString::try_from_static(command).map_err(|e| PeerError::io(command, e))?;
        let message = NetworkMessage::Unknown {
            command,
            payload: payload.to_vec(),
        };
        let told = self.send(message).and_then(|()| {
            if let Some(reply) = reply {
                self.wait_command(reply, super::ISLOCK_BOUND)?;
            }
            self.pinged()
        });
        told.map(|()| false).or_else(|e| (e.kind == FaultKind::Closed).then_some(true).ok_or(e))
    }

    /// A ping, then its pong within [`super::ISLOCK_BOUND`].
    ///
    /// # Errors
    ///
    /// No pong, as a harness fault.
    pub fn pinged(&mut self) -> Result<(), PeerError> {
        self.send(NetworkMessage::Ping(PING_NONCE))?;
        loop {
            if let NetworkMessage::Pong(PING_NONCE) =
                self.wait_command("pong", super::ISLOCK_BOUND)?
            {
                return Ok(());
            }
        }
    }

    /// Read frames until one whose wire command is `command`, or `timeout` elapses, and
    /// decode that one. A command dashcore does not model comes back as
    /// [`NetworkMessage::Unknown`]. Frames of other commands are skipped whole, without
    /// decoding their payloads.
    ///
    /// The bound is checked before each frame and set as the socket's read timeout, which
    /// applies to each read: a remote that trickles bytes can stretch one wait past `timeout`.
    ///
    /// # Errors
    ///
    /// A timeout, a closed socket, a frame of another network or over the size limit, or a
    /// `command` frame that does not decode, as a harness fault. The peer is unusable after
    /// any of them.
    pub fn wait_command(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<NetworkMessage, PeerError> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PeerError::timeout(command));
            }
            let (wire, frame) = self.read_frame(left, command)?;
            if wire == command {
                return RawNetworkMessage::consensus_decode(&mut frame.as_slice())
                    .map(|msg| msg.payload)
                    .map_err(|e| PeerError::io(command, e));
            }
        }
    }

    /// One whole frame: its wire command and its bytes, header included. `timeout` is the
    /// socket's read timeout: without it a silent remote blocks.
    fn read_frame(
        &mut self,
        timeout: Duration,
        waiting: &str,
    ) -> Result<(String, Vec<u8>), PeerError> {
        self.stream.set_read_timeout(Some(timeout)).map_err(|e| PeerError::io(waiting, e))?;
        let mut frame = vec![0; HEADER_LEN];
        read_exact(&mut self.stream, &mut frame, waiting)?;
        let word = |at: usize| {
            u32::from_le_bytes([frame[at], frame[at + 1], frame[at + 2], frame[at + 3]])
        };
        if word(0) != self.magic {
            return Err(PeerError::io(waiting, "network magic"));
        }
        let wire = wire_command(&frame[4..16]);
        let len = word(16) as usize;
        if len > MAX_MSG_SIZE {
            return Err(PeerError::io(waiting, format!("payload of {len} bytes")));
        }
        frame.resize(HEADER_LEN + len, 0);
        read_exact(&mut self.stream, &mut frame[HEADER_LEN..], waiting)?;
        Ok((wire, frame))
    }
}

/// A header's command field as its name: the bytes before the trailing NUL padding, so a NUL
/// inside the name stays in it and cannot match another command.
fn wire_command(field: &[u8]) -> String {
    let end = field.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    field[..end].iter().map(|&b| char::from(b)).collect()
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8], waiting: &str) -> Result<(), PeerError> {
    match stream.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if is_timeout(&e) => Err(PeerError::timeout(waiting)),
        Err(e) if is_closed(&e) => Err(PeerError::closed(waiting)),
        Err(e) => Err(PeerError::io(waiting, e)),
    }
}

fn our_version(
    addr: SocketAddr,
    services: ServiceFlags,
    timestamp: i64,
    agent: &str,
) -> NetworkMessage {
    let version = VersionMessage::new(
        services,
        timestamp,
        Address::new(&addr, ServiceFlags::NONE),
        Address::new(
            &SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            ServiceFlags::NONE,
        ),
        0x5843_4845_434b,
        agent.to_owned(),
        0,
        true,
        [0u8; 32],
    );
    NetworkMessage::Version(version)
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

fn is_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionRefused
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use dashcore::Network;
    use dashcore::consensus::encode::Decodable;
    use dashcore::hashes::sha256d;
    use dashcore::network::message::{NetworkMessage, RawNetworkMessage};
    use dashcore::network::message_blockdata::Inventory;

    use super::{Delivered, Peer, wire_command};

    /// A remote that answers the INV with a `getdata` for another hash, then the ping: nothing
    /// asked for the commitment, so it is not sent.
    #[test]
    fn a_getdata_for_another_hash_does_not_request_the_commitment() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut r = Peer {
                stream,
                magic: Network::Regtest.magic(),
                addr,
            };
            let bound = Duration::from_secs(5);
            let NetworkMessage::Inv(items) = r.wait_command("inv", bound).unwrap() else {
                unreachable!()
            };
            let other = Inventory::QuorumFinalCommitment(sha256d::Hash::from_byte_array([9; 32]));
            assert_ne!(items, [other]);
            r.send(NetworkMessage::GetData(vec![other])).unwrap();
            let NetworkMessage::Ping(nonce) = r.wait_command("ping", bound).unwrap() else {
                unreachable!()
            };
            r.send(NetworkMessage::Pong(nonce)).unwrap();
            r.wait_command("qfcommit", Duration::from_millis(300)).is_err()
        });
        let mut peer = Peer {
            stream: TcpStream::connect(addr).unwrap(),
            magic: Network::Regtest.magic(),
            addr,
        };
        let d = peer.deliver([1; 32], &[2, 3], Duration::from_secs(1)).unwrap();
        assert_eq!(d, Delivered::NotRequested);
        assert!(remote.join().unwrap(), "the commitment was sent");
    }

    /// A remote that answers the first ping, takes the pushed message and answers the second
    /// ping keeps the link (`false`); one that closes after the message closes it (`true`); one
    /// that answers nothing after it is a timeout fault.
    #[test]
    fn a_push_answers_whether_the_link_closed() {
        for (answer, want) in [(Some(true), Ok(false)), (Some(false), Ok(true)), (None, Err(()))] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let remote = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut r = Peer {
                    stream,
                    magic: Network::Regtest.magic(),
                    addr,
                };
                let bound = Duration::from_secs(5);
                let NetworkMessage::Ping(first) = r.wait_command("ping", bound).unwrap() else {
                    unreachable!()
                };
                r.send(NetworkMessage::Pong(first)).unwrap();
                let NetworkMessage::Unknown {
                    payload,
                    ..
                } = r.wait_command("pushed", bound).unwrap()
                else {
                    unreachable!()
                };
                let NetworkMessage::Ping(nonce) = r.wait_command("ping", bound).unwrap() else {
                    unreachable!()
                };
                match answer {
                    Some(true) => r.send(NetworkMessage::Pong(nonce)).unwrap(),
                    Some(false) => drop(r),
                    None => std::thread::sleep(crate::chain::xcheck::ISLOCK_BOUND * 2),
                }
                payload
            });
            let mut peer = Peer {
                stream: TcpStream::connect(addr).unwrap(),
                magic: Network::Regtest.magic(),
                addr,
            };
            let got = peer.push("pushed", &[5, 6]);
            assert_eq!(got.map_err(|e| assert!(e.is_timeout(), "{e}")), want, "{answer:?}");
            assert_eq!(remote.join().unwrap(), [5, 6]);
        }
    }

    /// A push pings and waits for that pong before it sends its message. The remote keeps back
    /// the first pong until a short read for another frame times out, then answers and reads on:
    /// it sees a ping, nothing until the pong is sent, the pushed message, then a ping. A push
    /// that sends its message before the first pong fails.
    #[test]
    fn a_push_sends_its_message_only_after_a_first_pong() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut r = Peer {
                stream,
                magic: Network::Regtest.magic(),
                addr,
            };
            let next = |r: &mut Peer, wait| {
                let (wire, frame) = r.read_frame(wait, "any")?;
                let msg = RawNetworkMessage::consensus_decode(&mut frame.as_slice()).unwrap();
                Ok::<_, super::PeerError>((wire, msg.payload))
            };
            let mut order = Vec::new();
            let Ok((wire, NetworkMessage::Ping(first))) = next(&mut r, Duration::from_secs(2))
            else {
                return order;
            };
            order.push(wire);
            if let Ok((wire, _)) = next(&mut r, Duration::from_millis(300)) {
                order.push(wire);
            }
            r.send(NetworkMessage::Pong(first)).unwrap();
            order.push("pong".to_owned());
            while let (true, Ok((wire, msg))) =
                (order.len() < 4, next(&mut r, Duration::from_secs(2)))
            {
                if let NetworkMessage::Ping(nonce) = msg {
                    r.send(NetworkMessage::Pong(nonce)).unwrap();
                }
                order.push(wire);
            }
            order
        });
        let mut peer = Peer {
            stream: TcpStream::connect(addr).unwrap(),
            magic: Network::Regtest.magic(),
            addr,
        };
        assert!(!peer.push("pushed", &[5]).unwrap());
        assert_eq!(remote.join().unwrap(), ["ping", "pong", "pushed", "ping"]);
    }

    #[test]
    fn a_wire_command_keeps_a_nul_inside_its_name() {
        assert_eq!(wire_command(b"qfcommit\0\0\0\0"), "qfcommit");
        assert_eq!(wire_command(b"qf\0commit\0\0\0"), "qf\0commit");
        assert_ne!(wire_command(b"qf\0commit\0\0\0"), "qfcommit");
        assert_eq!(wire_command(&[0; 12]), "");
    }
}
