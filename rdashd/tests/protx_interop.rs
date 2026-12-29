//! Core's `protx` wallet commands between two connected regtest nodes, each with its own wallet.
//! One node makes every provider transaction and the other checks and mines it, then they swap.
//! The programs are parameters: dashd v24 on both sides, and rdashd with dashd.
#![cfg(unix)]

mod common;
#[path = "protx_interop/nodes.rs"]
mod nodes;
#[path = "protx_interop/register.rs"]
mod register;
#[path = "protx_interop/shared.rs"]
mod shared;
#[path = "protx_interop/update.rs"]
mod update;

use common::net::Binary;
use nodes::Pair;

fn run(programs: [Binary; 2], flow: fn(&Pair)) {
    let mut pair = Pair::start(&programs);
    flow(&pair);
    pair.stop();
}

macro_rules! interop {
    ($pair:ident, $programs:expr) => {
        mod $pair {
            use super::*;

            #[test]
            fn registrations() {
                run($programs, register::flow);
            }

            #[test]
            fn updates() {
                run($programs, update::flow);
            }

            #[test]
            fn shared_masternodes() {
                run($programs, shared::flow);
            }
        }
    };
}

interop!(dashd_with_dashd, [Binary::dashd(), Binary::dashd()]);
interop!(rdashd_with_dashd, [Binary::rdashd(), Binary::dashd()]);
