//! DIFF-RPC against dashd v24 for the mixing commands: `coinjoin`, `coinjoinsalt`,
//! `getcoinjoininfo`, `setcoinjoinrounds` and `setcoinjoinamount`, on wallets that have no session
//! with a masternode. A mixing round between the two programs is `story_dsq_diff`'s and dashd-node's;
//! the texts of a session's states are in dash-coinjoin's tests.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use common::both::{Both, Kind, NOBODY, PHRASE};
use serde_json::{Value, json};

const SALT: &str = "00000000000000000000000000000000000000000000000000000000000000ab";

fn refused(both: &Both, wallet: &str, calls: &[(&str, Value, &str)]) {
    for (method, params, reason) in calls {
        both.refused(wallet, method, params.clone(), reason);
    }
}

/// The options, and what they refuse.
fn options(both: &Both) {
    let info = || both.ok("w", "getcoinjoininfo", json!([]));
    info();
    for (method, wrong, reason) in [
        ("setcoinjoinrounds", [json!(1), json!(17)], "Invalid number of rounds"),
        ("setcoinjoinamount", [json!(1), json!(21_000_001)], "Invalid amount of DASH"),
    ] {
        for value in wrong {
            both.refused("w", method, json!([value]), reason);
        }
        both.refused("w", method, json!([]), method);
        both.refused("w", method, json!(["8"]), "not of expected type");
        both.ok("w", method, json!([8]));
        info();
    }
}

/// The salt is refused, made, read and replaced.
fn salts(both: &Both) {
    refused(
        both,
        "w",
        &[
            ("coinjoinsalt", json!([]), "coinjoinsalt"),
            ("coinjoinsalt", json!(["none"]), "Must be a valid command"),
            ("coinjoinsalt", json!(["set"]), "coinjoinsalt set"),
            ("coinjoinsalt", json!(["set", "00"]), "must be of length 64"),
            ("coinjoinsalt", json!(["set", "0".repeat(64)]), "Invalid CoinJoin salt value"),
            ("coinjoinsalt", json!(["generate", "yes"]), "must be a JSON boolean"),
        ],
    );
    both.ok("w", "coinjoinsalt", json!(["set", SALT, true]));
    assert_eq!(both.text("w", "coinjoinsalt", json!(["get"])), SALT);
    both.refused("w", "coinjoinsalt", json!(["generate"]), "already has set CoinJoin salt");
    // The two salts are random, so only the reply `true` is compared.
    both.ok("w", "coinjoinsalt", json!(["generate", true]));
    let salts = both.nodes.each_ref().map(|node| {
        let reply = Both::ask(node, "w", "coinjoinsalt", &json!(["get"]));
        reply.expect("a salt").write()
    });
    assert_ne!(salts[0], salts[1]);
    assert!(salts.iter().all(|salt| !salt.contains(SALT)), "{salts:?}");
    both.ok("w", "coinjoinsalt", json!(["set", SALT, true]));

    both.ok("", "createwallet", json!(["watch", true, false, "", false, true, true]));
    let no_keys = "keys disabled, cannot perform CoinJoin";
    refused(
        both,
        "watch",
        &[
            ("coinjoinsalt", json!(["get"]), no_keys),
            ("coinjoinsalt", json!(["generate"]), no_keys),
            ("coinjoinsalt", json!(["set", SALT]), no_keys),
        ],
    );
    both.ok("", "unloadwallet", json!(["watch"]));
}

/// Mixing is started, looked at, reset and stopped, and refused in between. The nodes have no
/// peer, so the chain never counts as synced and the clients' timers do nothing.
fn mixing(both: &Both) {
    refused(
        both,
        "w",
        &[
            ("coinjoin", json!([]), "coinjoin"),
            ("coinjoin", json!(["none"]), "Must be a valid command"),
            ("coinjoin", json!(["stop"]), "No mix session to stop"),
            ("coinjoin", json!(["status"]), "No ongoing mix session"),
        ],
    );
    both.refused("none", "coinjoin", json!(["start"]), "does not exist or is not loaded");
    both.ok("w", "coinjoin", json!(["reset"]));
    both.ok("w", "coinjoin", json!(["start"]));
    both.refused("w", "coinjoin", json!(["start"]), "Mixing has been started already");
    both.refused("w", "coinjoinsalt", json!(["set", SALT, true]), "is currently mixing");
    both.ok("w", "coinjoin", json!(["status"]));
    both.ok("w", "getcoinjoininfo", json!([]));
    both.ok("w", "coinjoin", json!(["stop"]));
    both.refused("w", "coinjoin", json!(["stop"]), "No mix session to stop");
    both.ok("w", "getcoinjoininfo", json!([]));

    both.ok("w", "encryptwallet", json!(["pass"]));
    both.refused("w", "coinjoin", json!(["start"]), "Please unlock wallet for mixing");
    both.ok("w", "walletpassphrase", json!(["pass", 600, true]));
    both.ok("w", "coinjoin", json!(["start"]));
    both.ok("w", "coinjoin", json!(["stop"]));
}

fn commands(kind: Kind) {
    let mut both = Both::start(&["-keypool=5"]);
    both.restore("w", kind, PHRASE);
    let own = both.address("w", "own");
    both.mine(1, &own);
    both.mine(100, NOBODY);
    options(&both);
    salts(&both);
    mixing(&both);

    both.restart(&["-keypool=5", "-enablecoinjoin=0"]);
    both.ok("w", "getcoinjoininfo", json!([]));
    for command in ["start", "stop", "status", "reset"] {
        both.refused("w", "coinjoin", json!([command]), "-enablecoinjoin=0");
    }
    both.stop();
}

#[test]
fn mixing_commands_are_dashds() {
    commands(Kind::Descriptors);
}

#[test]
fn mixing_commands_of_a_legacy_wallet_are_dashds() {
    commands(Kind::Legacy);
}
