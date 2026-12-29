//! The wallet tests of two nodes: calls of one wallet, what either node says of it, and
//! `rdash-wallet` as a process of its own.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use super::*;

/// The arguments for the process that is the tool.
const TOOL: &str = "RDASHD_TEST_WALLET_TOOL";
/// An address of none of the wallets, which one of them watches.
pub const WATCHED: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";
pub const PASSPHRASE: &str = "a wallet's passphrase";
pub const FLAGS: [&str; 4] = ["-connect=0", "-listen=0", "-keypool=5", "-fallbackfee=0.0001"];

/// The body of the test `the_tool` in each test file that calls [`tool`], which starts it: the
/// tool reads a passphrase from its standard input.
pub fn be_the_tool() {
    let Ok(argv) = std::env::var(TOOL) else {
        return;
    };
    let argv: Vec<String> = serde_json::from_str(&argv).unwrap();
    std::process::exit(rdash_wallet::main_with(&argv, &mut std::io::sink(), false));
}

fn with_input(mut command: Command, input: &str) -> Output {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

pub fn tool(datadir: &Path, args: &[&str], input: &str) {
    let mut argv = vec!["rdash-wallet".to_owned(), "-regtest".to_owned(), datadir_arg(datadir)];
    argv.extend(args.iter().map(|arg| (*arg).to_owned()));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["the_tool", "--exact", "--nocapture"]).env(TOOL, json!(argv).to_string());
    let out = with_input(command, input);
    assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""), "{args:?}");
}

pub fn of_wallet(node: &RpcNode, wallet: &str, method: &str, params: &Value) -> Value {
    let body = json!({"method": method, "params": params, "id": 1}).to_string();
    let reply = post(node.port, &format!("/wallet/{wallet}"), Some(&cookie(&node.datadir)), &body);
    let mut reply: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(reply["error"], Value::Null, "{wallet}: {method} {params}");
    reply["result"].take()
}

pub fn new_address(node: &RpcNode, wallet: &str, label: &str) -> String {
    of_wallet(node, wallet, "getnewaddress", &json!([label])).as_str().unwrap().to_owned()
}

pub fn unlock(node: &RpcNode, wallet: &str) {
    of_wallet(node, wallet, "walletpassphrase", &json!([PASSPHRASE, 600]));
}

/// What a node says of `wallet`, whichever node it is.
pub fn state(node: &RpcNode, wallet: &str, addresses: &[String]) -> Value {
    let ask = |method: &str, params: Value| of_wallet(node, wallet, method, &params);
    let sorted = |mut list: Value| {
        list.as_array_mut().unwrap().sort_by_key(Value::to_string);
        list
    };
    let info = ask("getwalletinfo", json!([]));
    let of_info = |fields: [&str; 2]| fields.map(|field| info[field].clone());
    json!({
        "info": of_info(["descriptors", "txcount"]),
        "pool": of_info(["keypoolsize", "keypoolsize_hd_internal"]),
        "balances": ask("getbalances", json!([])),
        "coins": sorted(ask("listunspent", json!([0]))),
        "locked": sorted(ask("listlockunspent", json!([]))),
        "labels": sorted(ask("listlabels", json!([]))),
        "transactions": sorted(ask("listtransactions", json!(["*", 1000, 0, true]))),
        "addresses": addresses
            .iter()
            .map(|address| ask("getaddressinfo", json!([address])))
            .collect::<Vec<_>>(),
    })
}
