mod manager;
mod progress;
#[cfg_attr(not(test), expect(dead_code, reason = "tests select the owner's verifier"))]
mod seam;
mod sync_manager;

pub use manager::InstantSendManager;
#[cfg(test)]
pub(crate) use manager::{CACHE_TTL, PEER_CHECKS, PENDING_TTL};
pub use progress::InstantSendProgress;
