//! `zmtp_inbound` (RP0 ZQ1-5): arbitrary subscriber bytes, split arbitrarily, into dashd-rpc's
//! ZMTP 3.x PUB peer (`dashd_rpc::zmq::Peer`). No oracle: the peer is total (a panic is
//! libFuzzer's crash); after every feed its buffered input, queued output and subscriptions are
//! within their caps, and a closed peer stays closed with its reason; and the final peer (state,
//! buffers, subscriptions, queued output) is the same for the whole input fed at once, byte by
//! byte, and in the input's own split.
//!
//! Input: byte 0 seeds the split of the rest into chunks of 1 to 32 bytes; the rest is what the
//! peer sent.

use dashd_rpc::zmq::peer::{MAX_OUTPUT, MAX_SUBSCRIPTIONS};
use dashd_rpc::zmq::{Peer, State};
use node_l1::Divergence;

fn ensure(ok: bool, field: &'static str) -> Result<(), Divergence> {
    if ok {
        Ok(())
    } else {
        Err(Divergence {
            field,
        })
    }
}

/// Feeds `chunks` in turn, checking the caps and that a close is final after each.
fn run<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Result<Peer, Divergence> {
    let mut peer = Peer::new();
    let mut closed = None;
    for chunk in chunks {
        peer.feed(chunk);
        ensure(peer.buffered() <= Peer::MAX_BUFFERED, "buffered_over_cap")?;
        ensure(peer.pending_output() <= MAX_OUTPUT, "output_over_cap")?;
        ensure(peer.subscriptions().len() <= MAX_SUBSCRIPTIONS, "subscriptions_over_cap")?;
        if let Some(state) = closed {
            ensure(peer.state() == state, "left_closed")?;
        } else if matches!(peer.state(), State::Closed(_)) {
            closed = Some(peer.state());
        }
    }
    Ok(peer)
}

/// `bytes` in chunks of 1 to 32 bytes, their lengths from an xorshift sequence seeded by `seed`.
fn split(seed: u8, mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut x = u32::from(seed) | 0x100;
    let mut chunks = Vec::new();
    while !bytes.is_empty() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let (chunk, rest) = bytes.split_at((x as usize % 32 + 1).min(bytes.len()));
        chunks.push(chunk);
        bytes = rest;
    }
    chunks
}

pub(crate) fn check(data: &[u8]) -> Result<(), Divergence> {
    let Some((&seed, input)) = data.split_first() else {
        return Ok(());
    };
    let whole = run(std::iter::once(input))?;
    let bytes = run(input.chunks(1))?;
    let chunks = run(split(seed, input).into_iter())?;
    ensure(bytes == whole, "split_bytewise")?;
    ensure(chunks == whole, "split_chunks")
}
