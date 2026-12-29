//! `rdash-wallet dump` (IM2, US-IMP-09): rdashd's wallets go back to dashd v24. Core's own
//! `dash-wallet createfromdump` makes them of the dumps, and a dashd on the same chain has their
//! addresses, coins and balances, gives the same next addresses and spends from each.
#![cfg(target_os = "linux")]

mod common;

use common::datadir_import::{best, call, launch, pinned, stop};
use common::wallets::*;
use common::*;
use serde_json::json;

/// Each with whether it has descriptors and whether it is encrypted.
const WALLETS: [(&str, bool, bool); 4] = [
    ("described", true, false),
    ("legacy", false, false),
    ("described-sealed", true, true),
    ("legacy-sealed", false, true),
];

#[test]
fn the_tool() {
    be_the_tool();
}

#[test]
fn wallets_go_back_to_dashd_with_equal_addresses_and_balances() {
    let home = RetainedHome::new("im2-wallets-");
    let home = home.path();
    let [ours, cores] = ["ours", "cores"].map(|name| home.join(name));
    private_dir(&ours);
    private_dir(&cores);

    // A second backup of one minute gets the later `loadwallet` a warning.
    let flags = [&FLAGS[..], &["-createwalletbackups=0"]].concat();
    let node = RpcNode::start(home, &ours, &flags);
    let mine = |node: &RpcNode, blocks: u32, address: &str| {
        call(node, "generatetoaddress", &json!([blocks, address]).to_string());
    };
    let mut addresses = Vec::new();
    for (wallet, descriptors, sealed) in WALLETS {
        let passphrase = if sealed {
            PASSPHRASE
        } else {
            ""
        };
        let params = json!([wallet, false, false, passphrase, false, descriptors, false]);
        call(&node, "createwallet", &params.to_string());
        if sealed {
            unlock(&node, wallet);
        }
        addresses.push(new_address(&node, wallet, "mined"));
        mine(&node, 2, addresses.last().unwrap());
    }
    // Some of the first one's are not mature at the end.
    mine(&node, 100, &addresses[0]);
    of_wallet(&node, "legacy", "importaddress", &json!([WATCHED, "seen", false]));
    for (at, (wallet, ..)) in WALLETS.into_iter().enumerate() {
        let (next, ..) = WALLETS[(at + 1) % WALLETS.len()];
        let paid = new_address(&node, next, "paid");
        of_wallet(&node, wallet, "sendtoaddress", &json!([paid, 12.5]));
        of_wallet(&node, wallet, "sendtoaddress", &json!([WATCHED, 1]));
        addresses.push(paid);
    }
    mine(&node, 1, &addresses[0]);
    addresses.push(WATCHED.to_owned());
    for (wallet, ..) in WALLETS {
        of_wallet(&node, wallet, "syncwithvalidationinterfacequeue", &json!([]));
        let coins = of_wallet(&node, wallet, "listunspent", &json!([]));
        let coin = json!([{"txid": coins[0]["txid"], "vout": coins[0]["vout"]}]);
        of_wallet(&node, wallet, "lockunspent", &json!([false, coin, true]));
    }
    let tip = best(&node);
    stop(node);

    let blocks = home.join("bootstrap.dat");
    let argv = ["rdash-wallet", "-regtest", &datadir_arg(&ours), "exportblocks"];
    let mut out = std::fs::File::create(&blocks).unwrap();
    assert_eq!(rdash_wallet::main_with(&argv.map(str::to_owned), &mut out, false), 0);
    for (wallet, _, sealed) in WALLETS {
        let name = format!("-wallet={wallet}");
        let dump = format!("-dumpfile={}", home.join(wallet).display());
        let typed = if sealed {
            format!("{PASSPHRASE}\n")
        } else {
            String::new()
        };
        tool(&ours, &[&name, &dump, "dump"], &typed);
        let cores_tool = pinned().with_file_name("dash-wallet");
        let args = ["-regtest", &datadir_arg(&cores), &name, &dump, "createfromdump"];
        let out = output(command(&cores_tool, home, &args));
        assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""), "{wallet}");
    }

    let flags =
        [FLAGS.map(str::to_owned).to_vec(), vec![format!("-loadblock={}", blocks.display())]];
    let core = launch(&pinned(), home, &cores, &flags.concat(), &[]);
    wait_until("dashd has the chain", || best(&core) == tip);
    let node = RpcNode::start(home, &ours, &FLAGS);
    for (wallet, ..) in WALLETS {
        for node in [&core, &node] {
            let loaded = call(node, "loadwallet", &json!([wallet]).to_string());
            assert_eq!(loaded, json!({"name": wallet}));
        }
        let [cores, ours] = [&core, &node].map(|node| state(node, wallet, &addresses));
        assert!(ours["balances"]["mine"]["trusted"].as_f64().unwrap() > 900.0, "{wallet}");
        assert_eq!(cores, ours, "{wallet}");
    }
    for (wallet, _, sealed) in WALLETS {
        if sealed {
            unlock(&core, wallet);
            unlock(&node, wallet);
        }
        for _ in 0..3 {
            let next = [&core, &node].map(|node| new_address(node, wallet, ""));
            assert_eq!(next[0], next[1], "{wallet}");
        }
        of_wallet(&core, wallet, "sendtoaddress", &json!([WATCHED, 2]));
    }
    let paid = call(&core, "getrawmempool", "[]");
    assert_eq!(paid.as_array().unwrap().len(), WALLETS.len());
    stop(core);
    stop(node);
}
