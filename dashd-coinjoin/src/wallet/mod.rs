//! The mixing client over the node wallet's interface: one [`Mixer`] per loaded wallet, which a
//! [`ClientRuntime`] keeps and runs.

mod mixer;
mod ops;
mod runtime;

pub use mixer::{CallResult, Mixer};
pub use ops::{CallContext, MixingSigner, OpsWallet, Taken};
pub use runtime::{ClientCall, ClientNode, ClientRuntime, Worker};
