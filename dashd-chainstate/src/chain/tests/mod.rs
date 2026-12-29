//! V tests.

// Test gates and waits use raw channels; LO-9's ban is for the crate's own wait paths.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

mod abc;
mod actor;
mod attempt;
mod backlog;
mod blocks;
#[cfg(feature = "statedigest")]
mod cl_replay;
mod cl_scheme;
mod connect;
mod connector;
mod deployments;
#[cfg(feature = "statedigest")]
mod digest_tap;
mod dml_memo;
mod dmn;
mod ehf;
mod ehf_faults;
mod evo_chain;
mod evo_chain_cl;
mod evo_edges;
mod failure;
#[cfg(all(feature = "statedigest", not(any(miri, loom))))]
mod finish_report_node;
mod flush;
mod governance;
mod h4_qc_members;
mod import;
mod import_known;
mod index;
mod llmq;
mod llmq_lookup;
mod llmq_members;
mod llmq_mined_cache;
mod llmq_quorum;
mod locks;
mod mineable;
mod mnxcheck;
mod node_evo;
mod node_evo_bls;
mod node_evo_facade;
mod node_evo_lists;
mod node_stores;
mod on_v;
mod on_v_binding;
mod payloads;
#[cfg(feature = "planted-bugs")]
mod planted_p4a;
mod proposal_faults;
mod queue_hooks;
mod read_ahead;
mod read_faults;
mod rotated_reconnect;
mod route_a_mined;
mod route_b_off_v;
mod routes;
mod scan_routes;
mod scheme_guard;
// CH7a-5b: rig A/B, whose connectors write state-hash records.
#[cfg(all(feature = "statedigest", not(any(miri, loom))))]
mod scratch_state_hash;
mod signals;
mod signals_hold;
mod stop;
pub(crate) mod support;
mod undo_mined;
mod v19_window;
mod verify;
#[cfg(all(feature = "statedigest", not(any(miri, loom))))]
mod verify_evo;
mod view;
