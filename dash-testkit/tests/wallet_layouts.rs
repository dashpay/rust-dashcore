//! The rdashd at `RDASHD_PATH`, which is built without key-wallet's features `bls` and `eddsa`, reads
//! wallets of all three layouts of the key record (`dashd-wallet/tests/data/layouts`), and writes the
//! one that builds with the features write. `dashd-wallet`'s tests do the same in a build with them.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dash_testkit::{RustNode, RustNodeConfig, TestDir};
use dashcore_rpc::{Client, RpcApi};
use node_test_ports::free_port;
use serde_json::{Value, json};

const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dashd-wallet/tests/data/layouts")
        .join(format!("{name}.dat"))
}

fn call(rpc: &Client, method: &str, args: &[Value]) -> Value {
    rpc.call(method, args).unwrap_or_else(|e| panic!("{method}: {e}"))
}

/// The only key record in a wallet file. A page holds it whole.
fn record(file: &Path) -> Vec<u8> {
    let bytes = fs::read(file).unwrap();
    let starts: Vec<_> =
        (0..bytes.len()).filter(|&at| bytes[at..].starts_with(b"\xFFKWW")).collect();
    let [start] = starts[..] else {
        panic!("{} records in {}", starts.len(), file.display());
    };
    let section = |at: usize| {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        at + 4 + len as usize
    };
    let end = section(section(section(start + 6))) + 4;
    bytes[start..end].to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_rdashd_shares_its_wallets_with_every_build() {
    let dir = TestDir::new("wallet-layouts").unwrap();
    let datadir = dir.subdir("node").unwrap();
    let config = RustNodeConfig::new(&datadir).with_rpc(free_port());
    let node = RustNode::start(config.with_args(["-keypool=1", &format!("-mnemonic={PHRASE}")]));
    let node = node.await.unwrap();
    let rpc = node.rpc_with_timeout(Duration::from_secs(120)).unwrap();
    let wallets = datadir.join("regtest/wallets");

    call(&rpc, "createwallet", &[json!("new")]);
    let first = call(&rpc, "getnewaddress", &[]);
    let second = call(&rpc, "getnewaddress", &[]);
    call(&rpc, "unloadwallet", &[json!("new")]);
    assert!(
        record(&wallets.join("new/wallet.dat")) == record(&file("both")),
        "this rdashd writes another key record than builds with `bls` and `eddsa`"
    );

    for name in ["neither", "bls", "both", "neither-encrypted", "bls-encrypted", "both-encrypted"] {
        fs::create_dir(wallets.join(name)).unwrap();
        fs::copy(file(name), wallets.join(name).join("wallet.dat")).unwrap();
        let restored = format!("{name}-restored");
        let load: [(&str, &str, Vec<Value>); 2] = [
            (name, "loadwallet", vec![json!(name)]),
            (&restored, "restorewallet", vec![json!(restored), json!(file(name))]),
        ];
        for (wallet, method, args) in load {
            call(&rpc, method, &args);
            if name.ends_with("encrypted") {
                call(&rpc, "walletpassphrase", &[json!("pass"), json!(60)]);
            }
            let labelled = call(&rpc, "getaddressesbylabel", &[json!("a label")]);
            assert!(labelled.get(first.as_str().unwrap()).is_some(), "{wallet}: {labelled}");
            assert_eq!(call(&rpc, "getnewaddress", &[]), second, "{wallet}");
            call(&rpc, "signmessage", &[second.clone(), json!("signed")]);
            call(&rpc, "unloadwallet", &[json!(wallet)]);
        }
    }
    assert!(node.stop().await.unwrap().is_clean());
}
