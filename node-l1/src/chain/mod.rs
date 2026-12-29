//! `diff_chain` (node-program O2b §3–§6): a Core chain session driven by generated op
//! sequences, compared step by step with a second system (O2b-3b: `NodeSut`).
//!
//! O2b-3a runs the Core side alone: the generator's expectations, the shim's health and
//! same-process replay determinism are checked; nothing here is a certification leg (O2b-3 P6).

// A failed expectation of the harness's own construction is a harness bug: panicking is the
// report.
#![allow(clippy::expect_used)]

pub mod av;
pub mod build;
pub mod cbcl;
pub mod census;
pub mod compare;
pub mod core;
pub mod credit;
#[cfg(feature = "sut")]
pub mod diff;
pub mod evo;
pub mod evo_image;
pub mod generate;
pub mod intent;
pub mod is;
#[cfg(feature = "sut")]
pub mod legb;
pub mod mnhf;
pub mod mutate;
#[cfg(feature = "sut")]
pub mod node;
#[cfg(feature = "sut")]
pub mod params;
pub mod payable;
#[cfg(feature = "sut")]
pub mod payload_rejects;
#[cfg(feature = "l3")]
pub mod penalties;
pub mod protx;
pub mod quorum;
#[cfg(feature = "sut")]
pub mod reject_seeds;
pub mod reopen;
pub mod run;
pub mod shape;
pub mod step;
pub mod ties;
pub mod world;
#[cfg(feature = "l3")]
pub mod xcheck;

pub use run::{ChainTarget, Mode, Runner, fuzz_one, fuzz_target};
