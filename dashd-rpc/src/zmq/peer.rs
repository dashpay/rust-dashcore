//! One SUB peer of rdashd's PUB socket, as a state machine over bytes: [`Peer::feed`] takes what
//! the peer sent, [`Peer::take_output`] what to send it. No IO and no threads.

use super::CloseReason;
use super::codec::{
    self, COMMAND, GREETING_LEN, MAX_FRAME, MAX_HEADER, MORE, body_len, header_len,
};

/// The most subscriptions, duplicates included, one peer may hold (RFC 29/PUBSUB leaves the
/// table unbounded). Core publishes 19 topics.
pub const MAX_SUBSCRIPTIONS: usize = 128;

/// The most protocol bytes (greeting, READY, PONGs) waiting for [`Peer::take_output`]; a peer
/// that sends PINGs faster than it reads the PONGs is closed.
pub const MAX_OUTPUT: usize = 1024;

/// Where a peer is in the connection (RFC 23 §"Overall Behavior").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Reading the peer's greeting; rdashd's is queued.
    Greeting,
    /// The greetings agreed and rdashd's READY is queued; reading the peer's READY.
    Handshake,
    /// Both READYs exchanged: the peer subscribes and receives messages.
    Active,
    /// The connection must be closed; nothing more is read.
    Closed(CloseReason),
}

/// One peer's protocol state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    state: State,
    zmtp_3_0: bool,
    /// The bytes of the greeting or frame being read, never more than [`Peer::MAX_BUFFERED`].
    unit: Vec<u8>,
    out: Vec<u8>,
    subscriptions: Vec<Vec<u8>>,
    in_multipart: bool,
}

impl Default for Peer {
    fn default() -> Self {
        Self::new()
    }
}

impl Peer {
    /// The most inbound bytes a peer holds between calls.
    pub const MAX_BUFFERED: usize = MAX_HEADER + MAX_FRAME;

    /// A newly connected peer, with rdashd's whole greeting queued (RFC 23 §"Version
    /// Negotiation" lets a peer send it before reading the other's).
    pub fn new() -> Self {
        Self {
            state: State::Greeting,
            zmtp_3_0: false,
            unit: Vec::new(),
            out: codec::greeting().to_vec(),
            subscriptions: Vec::new(),
            in_multipart: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The inbound bytes held for an incomplete greeting or frame.
    pub fn buffered(&self) -> usize {
        self.unit.len()
    }

    /// The peer's subscriptions, duplicates included.
    pub fn subscriptions(&self) -> &[Vec<u8>] {
        &self.subscriptions
    }

    /// The length of [`Peer::take_output`]'s bytes, at most [`MAX_OUTPUT`].
    pub fn pending_output(&self) -> usize {
        self.out.len()
    }

    /// The bytes to send the peer, whole frames only, taken; these go ahead of any message.
    /// The caller writes them only between outbound messages, never inside a multipart
    /// notification, since a frame inside one would join it.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Whether an active peer subscribes to a message whose first frame is `topic`: RFC 29
    /// §"Message Filtering", some subscription is a prefix of it (the empty one matches all).
    pub fn wants(&self, topic: &[u8]) -> bool {
        self.state == State::Active && self.subscriptions.iter().any(|s| topic.starts_with(s))
    }

    /// Reads what the peer sent, in any split: bytes after a close are ignored.
    pub fn feed(&mut self, mut input: &[u8]) {
        loop {
            if matches!(self.state, State::Closed(_)) {
                self.unit = Vec::new();
                return;
            }
            let need = match self.needed() {
                Ok(need) => need,
                Err(reason) => {
                    self.state = State::Closed(reason);
                    continue;
                }
            };
            if self.unit.len() == need {
                let unit = std::mem::take(&mut self.unit);
                if let Err(reason) = self.process(&unit) {
                    self.state = State::Closed(reason);
                }
                self.unit = unit;
                self.unit.clear();
                continue;
            }
            if input.is_empty() {
                return;
            }
            let (now, rest) = input.split_at((need - self.unit.len()).min(input.len()));
            self.unit.extend_from_slice(now);
            input = rest;
            if self.state == State::Greeting
                && let Err(reason) = codec::check_greeting(&self.unit)
            {
                self.state = State::Closed(reason);
            }
        }
    }

    /// The length of the unit being read, as far as its buffered bytes tell.
    fn needed(&self) -> Result<usize, CloseReason> {
        if self.state == State::Greeting {
            return Ok(GREETING_LEN);
        }
        let Some(&flags) = self.unit.first() else {
            return Ok(1);
        };
        let header = header_len(flags)?;
        match self.unit.get(..header) {
            Some(h) => Ok(header + body_len(h)?),
            None => Ok(header),
        }
    }

    fn process(&mut self, unit: &[u8]) -> Result<(), CloseReason> {
        if self.state == State::Greeting {
            self.zmtp_3_0 = codec::is_zmtp_3_0(unit);
            codec::put_ready(&mut self.out);
            self.state = State::Handshake;
            return Ok(());
        }
        let flags = unit[0];
        let body = &unit[header_len(flags)?..];
        if flags & COMMAND != 0 {
            return self.command(body);
        }
        if self.state != State::Active {
            return Err(CloseReason::Unexpected);
        }
        let first = !self.in_multipart;
        self.in_multipart = flags & MORE != 0;
        match body.split_first() {
            Some((&op @ (0 | 1), prefix)) if first && !self.in_multipart => {
                self.subscribe(op == 1, prefix)
            }
            _ => Ok(()),
        }
    }

    /// RFC 23 §"The NULL Security Mechanism" (READY, ERROR), RFC 37 §"Heartbeating" (PING,
    /// PONG), RFC 37 §"Subscriptions" (SUBSCRIBE, CANCEL; 3.1 peers only). Other commands are
    /// ignored once active.
    fn command(&mut self, body: &[u8]) -> Result<(), CloseReason> {
        let (name, data) = codec::split_command(body)?;
        match (self.state, name) {
            (_, b"ERROR") => Err(CloseReason::PeerError),
            (State::Handshake, b"READY") => match codec::socket_type(data)? {
                b"SUB" | b"XSUB" => {
                    self.state = State::Active;
                    Ok(())
                }
                _ => Err(CloseReason::SocketType),
            },
            (State::Handshake, _) => Err(CloseReason::Unexpected),
            (_, b"SUBSCRIBE") if !self.zmtp_3_0 => self.subscribe(true, data),
            (_, b"CANCEL") if !self.zmtp_3_0 => self.subscribe(false, data),
            (_, b"PING") => {
                let context =
                    data.get(2..).filter(|c| c.len() <= 16).ok_or(CloseReason::Command)?;
                if self.out.len() + 2 + 5 + context.len() > MAX_OUTPUT {
                    return Err(CloseReason::OutputFull);
                }
                codec::put_command(&mut self.out, b"PONG", &[context]);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// RFC 29 §"Subscription Handling": a subscription adds a prefix, duplicates included; a
    /// cancel removes one equal prefix, if any.
    fn subscribe(&mut self, add: bool, prefix: &[u8]) -> Result<(), CloseReason> {
        if add {
            if self.subscriptions.len() == MAX_SUBSCRIPTIONS {
                return Err(CloseReason::Subscriptions);
            }
            self.subscriptions.push(prefix.to_vec());
        } else if let Some(i) = self.subscriptions.iter().position(|s| s == prefix) {
            self.subscriptions.swap_remove(i);
        }
        Ok(())
    }
}
