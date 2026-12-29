#[cfg(test)]
use crate::network::costs::ResponseCosts;
use bip324::futures::{handshake as v2_handshake, ProtocolSessionReader};
use bip324::io::{ProtocolError, ProtocolFailureSuggestion};
use bip324::{Error as Bip324Error, OutboundCipher, Role};
use dashcore::{
    consensus::encode,
    network::{
        address::Address,
        constants::{ServiceFlags, NODE_HEADERS_COMPRESSED},
        message::{NetworkMessage, RawNetworkMessage, RawNetworkMessageCodec},
        message_network::VersionMessage,
    },
    Network,
};
use futures::lock::Mutex;
use rand::Rng;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(test)]
use tokio::{io, net::TcpListener};
use tokio::{
    io::{AsyncRead, AsyncWriteExt, ReadBuf},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpStream,
    },
    task,
};
use tokio_stream::StreamExt;
use tokio_util::bytes::BytesMut;
use tokio_util::codec::{Decoder, FramedRead};
use tokio_util::either::Either;
use tokio_util::sync::CancellationToken;

use crate::chain::{Checkpoint, CheckpointManager};
use crate::network::costs::{as_sent, ChargeId, Ledger};
use crate::network::hub::Conn;
use crate::network::ledger::{RequestKey, RoutePeer};
use crate::network::legacy::bans::{Ban, Bans};
use crate::network::legacy::manager::NetworkState;
use crate::network::legacy::transport::{encrypt_message, V2Decoder};
use crate::network::limits::{
    normalize_user_agent, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, INITIAL_CAP_BYTES, WRITE_TIMEOUT,
};
use crate::network::{
    ConnId, InboundMessage, Misbehaviour, PeerId, PeerRef, PeerRefInner, TransportPreference,
};
use crate::{error::NetworkResult, NetworkError};

/// For the whole BIP324 handshake, from sending our key to the peer's version packet.
const V2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(120);

impl PeerRef {
    /// Captures connection `id` and its negotiated protocol version: manual if its address is a
    /// configured peer, local as Core's `CNetAddr::IsLocal` (127.0.0.0/8, 0.0.0.0/8 or ::1).
    pub(crate) fn legacy(id: PeerId, protocol_version: u32, bans: &Bans) -> Self {
        let ip = id.addr().ip().to_canonical();
        let local = ip.is_loopback() || matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 0);
        PeerRef {
            addr: id.addr(),
            conn: id.key(),
            protocol_version,
            handle: PeerRefInner::Legacy {
                id,
                manual: bans.is_configured(id.addr()),
                local,
            },
        }
    }
}

/// What a connection's reader took from the socket.
#[derive(Default)]
struct Received {
    bytes: AtomicU64,
    /// Whether the bytes of an unfinished message are buffered.
    partial: AtomicBool,
}

/// Counts bytes read, globally and per peer, to size the in-flight budgets from
/// measured throughput.
struct CountingReader<R> {
    inner: R,
    state: Arc<NetworkState>,
    received: Arc<Received>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &r {
            let n = (buf.filled().len() - before) as u64;
            self.state.bytes.fetch_add(n, Ordering::Relaxed);
            self.received.bytes.fetch_add(n, Ordering::Relaxed);
        }
        r
    }
}

enum SizedCodec {
    V1,
    V2(V2Decoder),
}

impl Decoder for SizedCodec {
    type Item = (RawNetworkMessage, u64);
    type Error = encode::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self {
            SizedCodec::V1 => {
                let before = src.len();
                let raw = RawNetworkMessageCodec.decode(src)?;
                Ok(raw.map(|raw| (raw, (before - src.len()) as u64)))
            }
            SizedCodec::V2(decoder) => decoder.decode(src),
        }
    }
}

/// Frames messages and records whether the bytes of an unfinished one are buffered.
struct TrackedCodec {
    codec: SizedCodec,
    received: Arc<Received>,
}

impl Decoder for TrackedCodec {
    type Item = (RawNetworkMessage, u64);
    type Error = encode::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let frame = self.codec.decode(src);
        let partial = matches!(frame, Ok(None)) && !src.is_empty();
        self.received.partial.store(partial, Ordering::Relaxed);
        frame
    }
}

/// The socket's write half, framing each message for the connection's transport.
struct PeerWriter {
    half: OwnedWriteHalf,
    framing: Framing,
}

enum Framing {
    V1 {
        magic: u32,
    },
    /// Packets must be encrypted in the order they are written, so the cipher
    /// lives behind the same lock as the socket.
    V2(OutboundCipher),
}

impl PeerWriter {
    async fn write_message(&mut self, msg: &NetworkMessage) -> std::io::Result<()> {
        let bytes = match &mut self.framing {
            // TODO: Take a reference to msg instead of cloning it
            Framing::V1 {
                magic,
            } => encode::serialize(&RawNetworkMessage {
                magic: *magic,
                payload: msg.clone(),
            }),
            Framing::V2(cipher) => encrypt_message(cipher, msg),
        };
        self.half.write_all(&bytes).await
    }
}

/// The socket's read half. Over V2 it first replays the bytes the handshake read past
/// the peer's version packet.
type LinkReader = Either<ProtocolSessionReader<OwnedReadHalf>, OwnedReadHalf>;

type PeerReader = FramedRead<CountingReader<LinkReader>, TrackedCodec>;

/// Returns a connection's reader with what it took from the socket.
fn peer_reader(
    reader: LinkReader,
    codec: SizedCodec,
    state: Arc<NetworkState>,
) -> (PeerReader, Arc<Received>) {
    let received = Arc::new(Received::default());
    let reader = FramedRead::new(
        CountingReader {
            inner: reader,
            state,
            received: received.clone(),
        },
        TrackedCodec {
            codec,
            received: received.clone(),
        },
    );
    (reader, received)
}

/// A TCP connection with its transport negotiated, ready for the version handshake.
struct Link {
    reader: LinkReader,
    codec: SizedCodec,
    writer: PeerWriter,
}

impl Link {
    fn v1(stream: TcpStream, magic: u32) -> Self {
        let (reader, half) = stream.into_split();
        Link {
            reader: Either::Right(reader),
            codec: SizedCodec::V1,
            writer: PeerWriter {
                half,
                framing: Framing::V1 {
                    magic,
                },
            },
        }
    }
}

/// Most garbage BIP324 allows before the garbage terminator.
const MAX_V2_GARBAGE_LEN: usize = 4095;

/// Random garbage to send after our key, as Dash Core's `GenerateRandomGarbage` does,
/// so the first flight of a V2 connection doesn't have a fixed length.
fn random_garbage() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut garbage = vec![0u8; rng.random_range(0..=MAX_V2_GARBAGE_LEN)];
    rng.fill(&mut garbage[..]);
    garbage
}

/// Whether a failed V2 handshake should be retried over V1.
///
/// A V1-only Dash Core node drops the connection once our 64-byte key fails its
/// magic check, which surfaces as a reset or EOF. A peer that answers with V1 magic
/// speaks V1 too. Other errors, and timeouts, are propagated instead, so a stalled
/// peer is not dialled a second time. (Dash Core reconnects over V1 on any disconnect
/// before the peer sent anything, timeouts included.)
fn should_fall_back_to_v1(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::Io(_, ProtocolFailureSuggestion::RetryV1)
            | ProtocolError::Internal(Bip324Error::V1Protocol)
    )
}

// Boxing every message would penalise the common small ones.
#[allow(clippy::large_enum_variant)]
pub enum PeerEvent {
    Message(PeerId, InboundMessage),
    Disconnected(PeerId),
}

/// Cloneable view of a peer, so the router can write without holding the peer-set lock.
#[derive(Clone)]
pub struct PeerHandle {
    id: PeerId,
    writer: Arc<Mutex<PeerWriter>>,
    pub(super) ledger: Arc<Ledger>,
    /// Response bytes this peer can have in flight, sized by the controller from the rate
    /// it serves at.
    cap: Arc<AtomicU64>,
    /// Bytes/s this peer serves while serving all it can, 0 until measured.
    serving_rate: Arc<AtomicU64>,
    /// Bytes/s this peer served over its last two seconds of serving all it could, 0 before.
    /// A rough stand-in for `serving_rate` while that is still being measured.
    served: Arc<AtomicU64>,
    headers2: bool,
    /// Child of the global shutdown; cancelling it stops the reader and closes the socket.
    token: CancellationToken,
}

impl PeerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.id.addr()
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    pub(super) fn serving_rate(&self) -> u64 {
        self.serving_rate.load(Ordering::Relaxed)
    }

    pub(super) fn served(&self) -> u64 {
        self.served.load(Ordering::Relaxed)
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.ledger.in_flight_bytes()
    }

    pub fn settled_replies(&self) -> u64 {
        self.ledger.settled()
    }

    #[cfg(test)]
    pub(crate) fn released_charges(&self) -> u64 {
        self.ledger.released()
    }

    /// Settles `reply` as the reader does when it decodes one, without reading bytes.
    #[cfg(test)]
    pub(crate) async fn settle_for_test(&self, reply: &NetworkMessage) {
        self.ledger.settle_untracked(reply, 0);
    }

    pub fn cap(&self) -> u64 {
        self.cap.load(Ordering::Relaxed)
    }

    /// Holds this peer's writer, so its sends wait until the returned guard drops.
    #[cfg(test)]
    pub(crate) async fn hold_writes(&self) -> impl Sized + '_ {
        self.writer.lock().await
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.token.is_cancelled()
    }

    pub async fn send(&self, msg: &NetworkMessage) -> NetworkResult<()> {
        // The sync layer sends a plain `getheaders`, since it does not know the peer.
        // The reader decompresses `Headers2` back to `Headers`.
        self.ledger.charge_untracked(&as_sent(msg, self.headers2));
        self.write(msg).await
    }

    /// Charges the replies a tracked request awaits, as this peer receives it.
    pub(crate) fn charge_tracked(&self, msg: &NetworkMessage) -> Vec<(RequestKey, ChargeId)> {
        self.ledger.charge_tracked(&as_sent(msg, self.headers2))
    }

    /// Writes `msg` as this peer receives it, charging nothing.
    pub(crate) async fn write(&self, msg: &NetworkMessage) -> NetworkResult<()> {
        let msg = as_sent(msg, self.headers2);
        let write = async {
            let mut writer = self.writer.lock().await;
            writer.write_message(&msg).await
        };
        let outcome = match tokio::time::timeout(WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("Write failed: {}", e)),
            // The peer stopped reading; treat it as a failed write.
            Err(_) => Err(format!("Write stalled for {}s", WRITE_TIMEOUT.as_secs())),
        };
        if let Err(reason) = outcome {
            tracing::warn!("Disconnecting {} due to write error: {}", self.id, reason);
            self.token.cancel();
            return Err(NetworkError::ConnectionFailed(reason));
        }
        Ok(())
    }
}

impl RoutePeer for PeerHandle {
    fn id(&self) -> PeerId {
        self.id()
    }
    fn in_flight_bytes(&self) -> u64 {
        self.in_flight_bytes()
    }
    fn cap(&self) -> u64 {
        self.cap()
    }
    fn serving_rate(&self) -> u64 {
        self.serving_rate()
    }
    fn served(&self) -> u64 {
        self.served()
    }
}

pub struct ConnectedPeer {
    handle: PeerHandle,
    version: VersionMessage,
    lag_ms: AtomicU32,
    received: Arc<Received>,
}

pub struct DisconnectedPeer {
    network: Network,
    addr: SocketAddr,
}

impl ConnectedPeer {
    pub fn addr(&self) -> SocketAddr {
        self.handle.addr()
    }

    pub fn id(&self) -> PeerId {
        self.handle.id()
    }

    pub(super) fn protocol_version(&self) -> u32 {
        self.version.version.min(dashcore::network::constants::PROTOCOL_VERSION)
    }

    pub fn version(&self) -> &VersionMessage {
        &self.version
    }

    pub fn handle(&self) -> PeerHandle {
        self.handle.clone()
    }

    /// (completed requests, average ms, worst ms).
    pub fn latency_stats(&self) -> (u64, f64, f64) {
        self.handle.ledger.latency_stats()
    }

    /// Handshake round-trip latency in ms (0 if unmeasured).
    pub fn lag_ms(&self) -> u32 {
        self.lag_ms.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.handle.token.cancel();
    }

    pub fn bytes_read(&self) -> u64 {
        self.received.bytes.load(Ordering::Relaxed)
    }

    /// Whether part of a message has arrived and the rest has not.
    pub fn partial_message(&self) -> bool {
        self.received.partial.load(Ordering::Relaxed)
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.handle.in_flight_bytes()
    }

    pub fn settled_replies(&self) -> u64 {
        self.handle.settled_replies()
    }

    pub fn set_cap(&self, bytes: u64) {
        self.handle.cap.store(bytes, Ordering::Relaxed);
    }

    pub fn cap(&self) -> u64 {
        self.handle.cap()
    }

    pub fn serving_rate(&self) -> u64 {
        self.handle.serving_rate()
    }

    pub fn set_serving_rate(&self, bytes_per_sec: u64) {
        self.handle.serving_rate.store(bytes_per_sec, Ordering::Relaxed);
    }

    pub(super) fn set_served(&self, bytes_per_sec: u64) {
        self.handle.served.store(bytes_per_sec, Ordering::Relaxed);
    }

    /// A handshaken connection `id` over a loopback socket, with no reader running.
    /// The far end discards what it reads, so sends succeed.
    #[cfg(test)]
    pub(crate) async fn for_test(id: PeerId) -> Self {
        let (link, mut far) = test_link().await;
        tokio::spawn(async move { io::copy(&mut far, &mut io::sink()).await });
        let ledger = Arc::new(Ledger::new(Arc::new(ResponseCosts::new())));
        Self::from_test_parts(
            id,
            Arc::new(Mutex::new(link.writer)),
            ledger,
            Arc::default(),
            CancellationToken::new(),
        )
    }

    /// A handshaken connection `id` over a loopback socket, its reader started as
    /// `connect` starts it. Returns both halves of the far end.
    #[cfg(test)]
    pub(crate) async fn for_test_duplex(
        id: PeerId,
        state: Arc<NetworkState>,
    ) -> (Self, tokio::net::tcp::OwnedReadHalf, OwnedWriteHalf) {
        let (link, far) = test_link().await;
        // A test writes in small pieces, which Nagle would hold back for a delayed ACK.
        far.set_nodelay(true).expect("loopback nodelay");
        let (far_read, far_write) = far.into_split();
        let (reader, received) = peer_reader(link.reader, link.codec, state.clone());
        let writer = Arc::new(Mutex::new(link.writer));
        let ledger = Arc::new(Ledger::new(state.costs.clone()));
        let token = CancellationToken::new();
        let magic = Network::Regtest.magic();
        let peer = PeerRef::legacy(id, dashcore::network::constants::PROTOCOL_VERSION, &state.bans);
        spawn_reader(peer, magic, reader, writer.clone(), state, token.clone(), ledger.clone());
        (Self::from_test_parts(id, writer, ledger, received, token), far_read, far_write)
    }

    /// A handshaken connection `id` over a loopback socket, its reader started as
    /// `connect` starts it. Returns the far end's write half, which feeds the reader.
    #[cfg(test)]
    pub(crate) async fn for_test_reading(
        id: PeerId,
        state: Arc<NetworkState>,
    ) -> (Self, OwnedWriteHalf) {
        let (peer, mut far_read, far_write) = Self::for_test_duplex(id, state).await;
        tokio::spawn(async move { io::copy(&mut far_read, &mut io::sink()).await });
        (peer, far_write)
    }

    #[cfg(test)]
    fn from_test_parts(
        id: PeerId,
        writer: Arc<Mutex<PeerWriter>>,
        ledger: Arc<Ledger>,
        received: Arc<Received>,
        token: CancellationToken,
    ) -> Self {
        ConnectedPeer {
            handle: PeerHandle {
                id,
                writer,
                ledger,
                cap: Arc::new(AtomicU64::new(INITIAL_CAP_BYTES)),
                serving_rate: Arc::new(AtomicU64::new(0)),
                served: Arc::new(AtomicU64::new(0)),
                headers2: false,
                token,
            },
            version: build_version(id.addr(), "test"),
            lag_ms: AtomicU32::new(1),
            received,
        }
    }
}

/// A V1 link over a loopback socket, and the socket's far end.
#[cfg(test)]
async fn test_link() -> (Link, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("bound address");
    let stream = TcpStream::connect(addr).await.expect("connect loopback");
    let (far, _) = listener.accept().await.expect("accept loopback");
    (Link::v1(stream, Network::Regtest.magic()), far)
}

impl DisconnectedPeer {
    pub fn new(addr: SocketAddr, network: Network) -> Self {
        DisconnectedPeer {
            network,
            addr,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    async fn open(&self) -> NetworkResult<TcpStream> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| {
                NetworkError::ConnectionFailed(format!(
                    "Connection to {} timed out after {}s",
                    self.addr,
                    CONNECT_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| {
                NetworkError::ConnectionFailed(format!("Failed to connect to {}: {}", self.addr, e))
            })?;
        // The latency ping follows other small writes, so Nagle would skew `lag_ms`.
        // Set it on every transport so V1 and V2 peers are measured alike.
        stream.set_nodelay(true).map_err(|e| {
            NetworkError::ConnectionFailed(format!("Failed to set TCP_NODELAY: {}", e))
        })?;
        Ok(stream)
    }

    /// Connect and negotiate the transport: BIP324 V2 unless `preference` is
    /// `V1Only`, reconnecting over V1 if `V2Preferred` and the peer doesn't speak V2.
    async fn open_link(&self, preference: TransportPreference) -> NetworkResult<Link> {
        let magic = self.network.magic();
        if preference == TransportPreference::V1Only {
            return Ok(Link::v1(self.open().await?, magic));
        }

        let (read_half, mut half) = self.open().await?.into_split();
        let garbage = Some(random_garbage());
        let handshake =
            v2_handshake(magic.to_le_bytes(), Role::Initiator, garbage, None, read_half, &mut half);
        let error = match tokio::time::timeout(V2_HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok((inbound, outbound, reader, _session_id))) => {
                return Ok(Link {
                    reader: Either::Left(reader),
                    codec: SizedCodec::V2(V2Decoder::new(magic, inbound)),
                    writer: PeerWriter {
                        half,
                        framing: Framing::V2(outbound),
                    },
                });
            }
            Ok(Err(e)) => e,
            Err(_) => return Err(NetworkError::Timeout),
        };

        if preference == TransportPreference::V2Preferred && should_fall_back_to_v1(&error) {
            tracing::debug!(
                target: "dash_spv::network",
                "V2 handshake with {} failed ({}), reconnecting over V1",
                self.addr, error
            );
            // The peer has already consumed our V2 key bytes, so the original stream
            // cannot be reused. Close it before dialling again.
            drop(half);
            return Ok(Link::v1(self.open().await?, magic));
        }
        Err(NetworkError::V2HandshakeFailed(error.to_string()))
    }

    pub async fn connect(
        self,
        state: Arc<NetworkState>,
        shutdown: CancellationToken,
    ) -> NetworkResult<ConnectedPeer> {
        let magic = self.network.magic();
        let Link {
            reader,
            codec,
            mut writer,
        } = self.open_link(state.transport_preference).await?;

        let transport_version = if matches!(writer.framing, Framing::V2(_)) {
            2
        } else {
            1
        };
        let (mut reader, received) = peer_reader(reader, codec, state.clone());

        handshake_send(
            &mut writer,
            NetworkMessage::Version(build_version(self.addr, &state.user_agent)),
        )
        .await?;

        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let mut peer_version: Option<VersionMessage> = None;
        let mut got_verack = false;

        while !(peer_version.is_some() && got_verack) {
            let raw = match tokio::time::timeout_at(deadline, reader.next()).await {
                Err(_) => return Err(NetworkError::Timeout),
                Ok(None) => return Err(NetworkError::PeerDisconnected),
                Ok(Some(Err(e))) => return Err(e.into()),
                Ok(Some(Ok((raw, _)))) => raw,
            };
            if raw.magic != magic {
                return Err(NetworkError::ProtocolError("wrong network magic".into()));
            }
            match raw.payload {
                NetworkMessage::Version(v) => {
                    // BIP155: sendaddrv2 must be sent BEFORE verack.
                    handshake_send(&mut writer, NetworkMessage::SendAddrV2).await?;
                    handshake_send(&mut writer, NetworkMessage::Verack).await?;
                    peer_version = Some(v);
                }
                NetworkMessage::Verack => got_verack = true,
                NetworkMessage::Ping(n) => {
                    handshake_send(&mut writer, NetworkMessage::Pong(n)).await?
                }
                _ => {}
            }
        }

        let version = peer_version.ok_or(NetworkError::PeerDisconnected)?;

        // A peer lacking a service silently ignores those requests, stalling its
        // slots until timeout, so drop it now.
        let required_services = state.required_services;
        if !version.services.has(required_services) {
            tracing::warn!(
                target: "dash_spv::network",
                "dropping {}: lacks required services {} (advertises {})",
                self.addr, required_services, version.services
            );
            state.bans.ban(self.addr, Ban::MissingServices).await;
            return Err(NetworkError::ConnectionFailed(format!(
                "peer {} lacks required services {}",
                self.addr, required_services
            )));
        }

        // A peer below the last checkpoint cannot serve the checkpoint segments, and its empty
        // answer would mark the tip segment above them complete with no headers.
        let last_checkpoint = CheckpointManager::for_network(self.network)
            .last_checkpoint_before_height(u32::MAX)
            .map_or(0, Checkpoint::height);

        if (version.start_height.max(0) as u32) < last_checkpoint {
            tracing::warn!(
                target: "dash_spv::network",
                "dropping {}: at height {}, below the last checkpoint {}",
                self.addr, version.start_height, last_checkpoint
            );

            state.bans.ban(self.addr, Ban::Kicked).await;

            return Err(NetworkError::ConnectionFailed(format!(
                "peer {} is below the last checkpoint {}",
                self.addr, last_checkpoint
            )));
        }

        // Announce sendheaders only after the handshake is fully complete, compressed
        // (DIP-25, ~half the bytes) if the peer advertises it.
        let headers2 = version.services.has(NODE_HEADERS_COMPRESSED);
        let announce = if headers2 {
            NetworkMessage::SendHeaders2
        } else {
            NetworkMessage::SendHeaders
        };
        handshake_send(&mut writer, announce).await?;

        // Pinging before the handshake completes makes some peers drop us.
        let mut lag_ms: u32 = 0;
        let ping_nonce: u64 = rand::random();
        let ping_sent = tokio::time::Instant::now();
        if handshake_send(&mut writer, NetworkMessage::Ping(ping_nonce)).await.is_ok() {
            let deadline = ping_sent + HANDSHAKE_TIMEOUT;
            while let Ok(Some(Ok((raw, _)))) =
                tokio::time::timeout_at(deadline, reader.next()).await
            {
                if raw.magic != magic {
                    continue;
                }
                match raw.payload {
                    NetworkMessage::Pong(n) if n == ping_nonce => {
                        lag_ms = ping_sent.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
                        break;
                    }
                    NetworkMessage::Ping(n) => {
                        let _ = handshake_send(&mut writer, NetworkMessage::Pong(n)).await;
                    }
                    _ => {}
                }
            }
        }

        let id = PeerId::next(self.addr);
        let writer = Arc::new(Mutex::new(writer));
        let ledger = Arc::new(Ledger::new(state.costs.clone()));
        // The controller grows it from the peer's measured serving rate.
        let cap = Arc::new(AtomicU64::new(INITIAL_CAP_BYTES));
        let token = shutdown.child_token();
        let common_version = version.version.min(dashcore::network::constants::PROTOCOL_VERSION);
        let peer = PeerRef::legacy(id, common_version, &state.bans);
        spawn_reader(peer, magic, reader, writer.clone(), state, token.clone(), ledger.clone());

        log_connected(self.addr, id.key(), &version, transport_version, lag_ms);

        Ok(ConnectedPeer {
            handle: PeerHandle {
                id,
                writer,
                ledger,
                cap,
                serving_rate: Arc::new(AtomicU64::new(0)),
                served: Arc::new(AtomicU64::new(0)),
                headers2,
                token,
            },
            version,
            lag_ms: AtomicU32::new(lag_ms),
            received,
        })
    }
}

fn spawn_reader(
    peer: PeerRef,
    magic: u32,
    mut reader: PeerReader,
    writer: Arc<Mutex<PeerWriter>>,
    state: Arc<NetworkState>,
    shutdown: CancellationToken,
    ledger: Arc<Ledger>,
) {
    state.open.lock().insert(peer.conn());
    tokio::spawn(async move {
        let addr = peer.id();
        let inbound = &state.inbound;
        let mut ping =
            tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
        let mut last_ping = None;
        let mut last_seen = tokio::time::Instant::now();
        while !shutdown.is_cancelled() {
            let next = tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ping.tick() => {
                    if last_ping.is_some_and(|sent| last_seen < sent) {
                        tracing::warn!("NETWORK: {} did not answer a ping in {}s", addr, PING_INTERVAL.as_secs());
                        break;
                    }
                    last_ping = Some(tokio::time::Instant::now());
                    if !reader_write(&writer, &NetworkMessage::Ping(rand::random())).await {
                        break;
                    }
                    continue;
                }
                next = reader.next() => next,
            };
            last_seen = tokio::time::Instant::now();
            match next {
                None => break,
                Some(Err(e)) => {
                    tracing::error!("NETWORK: reader {} stopped: {}", addr, e);
                    if !matches!(e, encode::Error::Io(_)) {
                        state.misbehaving(&peer, Misbehaviour::Undecodable).await;
                    }
                    break;
                }
                Some(Ok((raw, size))) => {
                    if raw.magic != magic {
                        continue;
                    }
                    if !matches!(raw.payload, NetworkMessage::NotFound(_)) {
                        ledger.settle_untracked(&raw.payload, size);
                    }
                    match raw.payload {
                        NetworkMessage::Ping(nonce) => {
                            if !reader_write(&writer, &NetworkMessage::Pong(nonce)).await {
                                break;
                            }
                        }
                        NetworkMessage::Headers2(compressed) => {
                            // X11 is CPU-bound, so it must not hold an async worker.
                            let decompressed = task::spawn_blocking(move || {
                                InboundMessage::decompressed(&compressed)
                            })
                            .await;

                            match decompressed {
                                Ok(Ok(msg)) => {
                                    let msg = msg.with_sender(peer.clone());
                                    if inbound.push(addr, msg, size, &shutdown).await {
                                        ping.reset();
                                    }
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!(
                                        target: "dash_spv::network",
                                        "headers2 from {} failed to decompress: {}",
                                        addr,
                                        e
                                    );
                                    state.misbehaving(&peer, Misbehaviour::Undecodable).await;
                                    break;
                                }
                                Err(e) => {
                                    tracing::error!(
                                        target: "dash_spv::network",
                                        "headers2 task for {} failed: {}",
                                        addr,
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                        payload => {
                            let msg = InboundMessage::from(payload).with_sender(peer.clone());
                            if inbound.push(addr, msg, size, &shutdown).await {
                                ping.reset();
                            }
                        }
                    }
                }
            }
        }

        inbound.disconnected(addr);
    });
}

/// A new connection's address and key, and the version the peer sent.
fn log_connected(
    addr: SocketAddr,
    conn: ConnId,
    version: &VersionMessage,
    transport: u8,
    lag_ms: u32,
) {
    tracing::info!(
        target: "dash_spv::network",
        "peer connected: {addr} conn={} | v{transport} lag={lag_ms}ms height={} protocol={} agent={:?}",
        conn.0,
        version.start_height,
        version.version,
        version.user_agent,
    );
}

pub(super) fn build_version(peer: SocketAddr, user_agent: &str) -> VersionMessage {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let unspecified: SocketAddr = ([0u8, 0, 0, 0], 0).into();
    VersionMessage::new(
        // Needed for peers to honour our `sendheaders2`; we serve nothing else.
        ServiceFlags::NONE | NODE_HEADERS_COMPRESSED,
        now,
        Address::new(&peer, ServiceFlags::NETWORK),
        Address::new(&unspecified, ServiceFlags::NONE),
        rand::random(),
        normalize_user_agent(user_agent),
        0,
        false,
        [0u8; 32],
    )
}

async fn reader_write(writer: &Mutex<PeerWriter>, msg: &NetworkMessage) -> bool {
    let write = async { writer.lock().await.write_message(msg).await };
    matches!(tokio::time::timeout(WRITE_TIMEOUT, write).await, Ok(Ok(())))
}

async fn handshake_send(writer: &mut PeerWriter, payload: NetworkMessage) -> NetworkResult<()> {
    writer
        .write_message(&payload)
        .await
        .map_err(|e| NetworkError::ConnectionFailed(format!("handshake write failed: {}", e)))?;
    writer
        .half
        .flush()
        .await
        .map_err(|e| NetworkError::ConnectionFailed(format!("handshake flush failed: {}", e)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Error as IoError, ErrorKind};

    use super::*;
    use crate::network::limits::MAX_USER_AGENT_LEN;

    fn io_error(kind: ErrorKind) -> ProtocolError {
        IoError::from(kind).into()
    }

    /// Complete messages left in the buffer after a decoded one are no unfinished message.
    #[test]
    fn only_an_unfinished_message_counts_as_partial() {
        let received = Arc::new(Received::default());
        let mut codec = TrackedCodec {
            codec: SizedCodec::V1,
            received: received.clone(),
        };
        let ping = encode::serialize(&RawNetworkMessage {
            magic: 1,
            payload: NetworkMessage::Ping(1),
        });
        let mut src = BytesMut::from([ping.as_slice(); 3].concat().as_slice());
        src.truncate(3 * ping.len() - 1);
        for _ in 0..2 {
            assert!(codec.decode(&mut src).unwrap().is_some());
            assert!(!src.is_empty() && !received.partial.load(Ordering::Relaxed));
        }
        assert!(codec.decode(&mut src).unwrap().is_none());
        assert!(received.partial.load(Ordering::Relaxed));
        src.extend_from_slice(&ping[ping.len() - 1..]);
        assert!(codec.decode(&mut src).unwrap().is_some());
        assert!(codec.decode(&mut src).unwrap().is_none());
        assert!(!received.partial.load(Ordering::Relaxed));
    }

    #[test]
    fn v1_fallback_only_on_v2_protocol_failures() {
        // A V1-only peer hangs up or answers with V1 magic: retry over V1.
        assert!(should_fall_back_to_v1(&ProtocolError::eof()));
        assert!(should_fall_back_to_v1(&io_error(ErrorKind::ConnectionReset)));
        assert!(should_fall_back_to_v1(&Bip324Error::V1Protocol.into()));

        // Other failures are surfaced rather than masked by a V1 retry.
        assert!(!should_fall_back_to_v1(&io_error(ErrorKind::BrokenPipe)));
        assert!(!should_fall_back_to_v1(&Bip324Error::PacketTooBig.into()));
    }

    /// A connection logs its key and the peer's version at `INFO`, the agent quoted.
    #[test]
    fn a_connection_logs_its_key_and_the_peer_version() {
        let logs = crate::test_utils::log_lines::LogLines::capture();
        let addr: SocketAddr = ([192, 0, 2, 1], 9999).into();
        let version = build_version(addr, "Dash Core:24.0.2");
        log_connected(addr, ConnId(7), &version, 2, 40);
        assert_eq!(
            logs.take(),
            [format!(
                "INFO dash_spv::network: peer connected: 192.0.2.1:9999 conn=7 | v2 lag=40ms \
                 height={} protocol={} agent=\"/Dash Core:24.0.2/\"",
                version.start_height, version.version
            )]
        );
    }

    #[test]
    fn version_user_agent_is_delimited_and_capped() {
        let peer: SocketAddr = ([127, 0, 0, 1], 9999).into();
        let wire_agent = |agent: &str| build_version(peer, agent).user_agent;

        assert_eq!(wire_agent("dash-spv:1.0"), "/dash-spv:1.0/");
        assert_eq!(wire_agent("/dash-spv:1.0"), "/dash-spv:1.0/");
        assert_eq!(wire_agent("dash-spv:1.0/"), "/dash-spv:1.0/");
        assert_eq!(wire_agent("/dash-spv:1.0/"), "/dash-spv:1.0/");

        let long = wire_agent(&"a".repeat(300));
        assert_eq!(long.len(), MAX_USER_AGENT_LEN);
        assert_eq!(long, format!("/{}/", "a".repeat(MAX_USER_AGENT_LEN - 2)));

        // The 2-byte `é` starts on the last byte the body can hold, so it is dropped whole.
        let straddling =
            wire_agent(&format!("{}é{}", "a".repeat(MAX_USER_AGENT_LEN - 3), "b".repeat(10)));
        assert_eq!(straddling, format!("/{}/", "a".repeat(MAX_USER_AGENT_LEN - 3)));
    }

    /// Each connection has its own key, even at one address, and a reference to it carries it.
    #[test]
    fn connections_are_keyed_by_their_counter() {
        let addr: SocketAddr = ([192, 0, 2, 1], 9999).into();
        let (first, second) = (PeerId::for_test(addr, 7), PeerId::for_test(addr, 8));
        assert_eq!(first.key(), ConnId(7));
        assert_ne!(first.key(), second.key());
        let reference =
            PeerRef::legacy(second, dashcore::network::constants::PROTOCOL_VERSION, &Bans::new([]));
        assert_eq!((reference.key(), reference.conn()), (second.key(), second.key()));
    }
}
