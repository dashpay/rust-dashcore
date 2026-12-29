//! [OPUS-ONLY] The family's signing call site (§1.6): a lock's signature from the quorum Core's
//! batch verification selects for it, through the signing-quorum helper.
// Core: instantsend/net_instantsend.cpp:104-161, :332-358 at the oracle pin

use dash_pkc::bls::BlsSigBytes;

use super::{Lock, LockSig, is_llmq};
use crate::chain::quorum::SignSite;
use crate::chain::world::World;

/// Core's `nSignHeight` for a lock on a cycle at `cycle_h`: the cycle's last block once the tip
/// is past the next cycle's base, else -1, the tip.
pub fn sign_height(w: &World, cycle_h: u32) -> i32 {
    let (_, interval) = is_llmq();
    match cycle_h + interval < w.blocks[w.tip].height {
        true => (cycle_h + interval - 1) as i32,
        false => -1,
    }
}

/// The rows Core's first pass and its retry select for `lock` on `w`'s active chain.
pub fn passes(w: &World, lock: &Lock) -> Option<(Option<usize>, Option<usize>)> {
    let (t, _) = is_llmq();
    let h = sign_height(w, w.blocks[w.id(&lock.cycle)?].height);
    let id = lock.request_id();
    let pick = |site| w.quorums.signing_quorum(w, w.tip, t, &id, h, site);
    Some((pick(SignSite::IslockFirst), pick(SignSite::IslockRetry)))
}

/// [`super::Signer`]: the first pass's row signs a valid lock. A bad one is signed by a row of
/// the type neither pass selects (`Bad` even), else by the first pass's row over another
/// message.
pub fn lock_sig(w: &World, lock: &Lock, sig: LockSig) -> Option<BlsSigBytes> {
    let (first, retry) = passes(w, lock)?;
    let first = first?;
    let id = lock.request_id();
    let LockSig::Bad(pick) = sig else {
        return w.quorums.sign(first, &id, &lock.txid);
    };
    let (t, _) = is_llmq();
    let rows = w.quorums.rows.iter().enumerate();
    let other = rows
        .filter(|(i, r)| r.llmq_type == t && r.sk.is_some() && *i != first && Some(*i) != retry)
        .map(|(i, _)| i)
        .next()
        .filter(|_| pick % 2 == 0);
    let mut msg = lock.txid;
    msg[0] ^= u8::from(other.is_none());
    w.quorums.sign(other.unwrap_or(first), &id, &msg)
}

#[cfg(all(test, feature = "sut"))]
mod tests;
