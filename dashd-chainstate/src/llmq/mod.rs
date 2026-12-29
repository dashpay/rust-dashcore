//! CH7b's LLMQ integration (CH7 §2.2, §4): the process-wide members facade V validates with, and
//! the routes every other caller takes to it (EV addendum §2.6).
//!
//! - [`cache`]: Core's `unordered_lru_cache` and `PerLlmqTypeCache`, which the facade and the
//!   runtime rows keep (§4.2.1, §4.4);
//! - [`capability`]: `OnValidation`, the sealed proof of running on V under the gate (§2.6);
//! - [`facade`]: `MembersFacade`, its gate, V's attempt handle and route A's raw and mined rows
//!   (§4.2.1, D94);
//! - [`members`]: Core's members call over the facade's caches, and the precompute loop (§4.2.2);
//! - [`mined`]: the key-only lookups of pooled and templated asset unlocks;
//! - [`quorum`]: the quorum object, its caches, and `GetQuorum` over a capability (§4.4, D13);
//! - [`rows`]: the runtime rotation-snapshot rows, with Core's snapshot-cache sections (§4.4);
//! - [`shadow`]: the node's side of an mnxcheck comparison, which changes no state (EV addendum
//!   §4.3);
//! - [`source`]: `NodeLlmqSource`, the lists and block reads LQ1 computes members from (§4.2.5).

pub mod cache;
mod cap_probes;
pub mod capability;
pub mod facade;
pub mod members;
pub mod mined;
pub mod quorum;
pub mod rows;
pub mod shadow;
pub mod source;
