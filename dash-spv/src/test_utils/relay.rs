//! A TCP relay between a client and a node, for the dashd tests: it delays every chunk each way
//! by a fixed latency and records the V1 messages each side writes, on the socket side.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// What Core's outbound side writes, step by step, as `ProcessMessage` and `SendMessages` order
/// it for a full-relay connection: `version` on connect; on the peer's `version`, `sendaddrv2`,
/// `verack` and `getaddr`; on its `verack`, `sendheaders2` (or `sendheaders`), `sendcmpct`,
/// `senddsq`, then the first `ping`; `pong` to its ping. SPV leaves out only `senddsq`: it takes
/// no CoinJoin queues (B1/R5, D13).
pub const CORE_OUTBOUND: [&[&str]; 3] = [
    &["version"],
    &["sendaddrv2", "verack", "getaddr", "sendheaders2", "sendcmpct", "ping"],
    &["pong"],
];

/// What a Core node writes to a peer that dialled it, in the order its `ProcessMessage` pushes
/// them: on the dialler's `version` its own `version`, then `sendaddrv2` and `verack`; on the
/// dialler's `verack`, `sendheaders2` (the dialler advertises compressed headers), `sendcmpct`,
/// `senddsq`, then `SendMessages`' first `ping`.
pub const CORE_INBOUND: [&[&str]; 2] =
    [&["version", "sendaddrv2", "verack"], &["sendheaders2", "sendcmpct", "senddsq", "ping"]];

/// One V1 message the relay saw.
#[derive(Clone, Debug)]
pub struct Frame {
    /// The relayed connection, counted from 0 in accept order.
    pub conn: usize,
    /// Written by the client, else by the node.
    pub from_client: bool,
    pub command: String,
    pub payload: Vec<u8>,
}

/// A listening relay to one node. Dropping it ends every relayed connection.
pub struct Relay {
    addr: SocketAddr,
    frames: Arc<Mutex<Vec<Frame>>>,
    task: JoinHandle<()>,
}

impl Relay {
    /// A relay on a free local port to `node`, adding `latency` to every chunk in each direction.
    pub async fn start(node: SocketAddr, latency: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind the relay");
        let addr = listener.local_addr().expect("the relay's address");
        let frames = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&frames);
        let task = tokio::spawn(async move {
            let mut pumps = tokio::task::JoinSet::new();
            for conn in 0.. {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let Ok(upstream) = TcpStream::connect(node).await else {
                    continue;
                };
                let (client_read, client_write) = client.into_split();
                let (node_read, node_write) = upstream.into_split();
                let side = |from_client| Side {
                    conn,
                    from_client,
                    latency,
                    frames: Arc::clone(&log),
                };
                pumps.spawn(side(true).pump(client_read, node_write));
                pumps.spawn(side(false).pump(node_read, client_write));
            }
        });
        Self {
            addr,
            frames,
            task,
        }
    }

    /// Where the client dials.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Every V1 message seen so far, in the order the relay read them.
    pub fn frames(&self) -> Vec<Frame> {
        self.frames.lock().clone()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Side {
    conn: usize,
    from_client: bool,
    latency: Duration,
    frames: Arc<Mutex<Vec<Frame>>>,
}

impl Side {
    async fn pump(self, mut from: OwnedReadHalf, to: OwnedWriteHalf) {
        let (tx, rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let mut writer = tokio::task::JoinSet::new();
        writer.spawn(deliver(rx, to));
        let mut parsed = Some(Vec::new());
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if let Some(pending) = parsed.as_mut() {
                pending.extend_from_slice(&buf[..n]);
                if !self.record(pending) {
                    parsed = None;
                }
            }
            if tx.send((Instant::now() + self.latency, buf[..n].to_vec())).is_err() {
                break;
            }
        }
        drop(tx);
        while writer.join_next().await.is_some() {}
    }

    /// Records the whole V1 messages at the front of `pending` and keeps the rest; `false` once
    /// the bytes are not V1 framing (a V2 connection).
    fn record(&self, pending: &mut Vec<u8>) -> bool {
        while pending.len() >= 24 {
            let command = &pending[4..16];
            let end = command.iter().position(|&b| b == 0).unwrap_or(12);
            if end == 0
                || !command[..end].iter().all(u8::is_ascii_alphanumeric)
                || command[end..].iter().any(|&b| b != 0)
            {
                return false;
            }
            let len = u32::from_le_bytes(pending[16..20].try_into().expect("4 bytes")) as usize;
            if pending.len() < 24 + len {
                break;
            }
            let frame = Frame {
                conn: self.conn,
                from_client: self.from_client,
                command: String::from_utf8_lossy(&command[..end]).into_owned(),
                payload: pending[24..24 + len].to_vec(),
            };
            self.frames.lock().push(frame);
            pending.drain(..24 + len);
        }
        true
    }
}

async fn deliver(mut rx: mpsc::UnboundedReceiver<(Instant, Vec<u8>)>, mut to: OwnedWriteHalf) {
    while let Some((at, chunk)) = rx.recv().await {
        tokio::time::sleep_until(at).await;
        if to.write_all(&chunk).await.is_err() {
            return;
        }
    }
    let _ = to.shutdown().await;
}
