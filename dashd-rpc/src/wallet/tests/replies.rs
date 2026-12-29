//! The handlers' replies against dashd v24.0.7's, as contrib/node/wallet-rpc-replies recorded them:
//! argument errors and what empty wallets answer.

use std::io::BufRead as _;

use dashd_wallet_api::{DescriptorInfo, HdInfo, SecretBytes};

use super::*;
use crate::request::{get_int_i32, values};

/// Calls that fail in the fake, for an operation it does not model.
const NOT_MODELLED: usize = 42;
const GENESIS: &str = "000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e";

/// dashd's wallets of the session: `d` has descriptors, `l` is a legacy one, `w` has no secret
/// keys, `b` is blank, and `e` is encrypted and locked.
pub(crate) fn wallets(rig: &Rig) {
    for (name, disable_private_keys, blank, descriptors) in [
        ("d", false, false, true),
        ("l", false, false, false),
        ("w", true, false, false),
        ("b", false, true, false),
        ("e", false, false, true),
    ] {
        let options = CreateOptions {
            disable_private_keys,
            blank,
            descriptors,
            ..CreateOptions::default()
        };
        rig.loader.create(name, options).unwrap();
        rig.loader.fake(name).unwrap().edit(|data| {
            let has_seed = !disable_private_keys && !blank;
            data.hd = has_seed.then(|| HdInfo {
                chain_id: [0; 32],
                accounts: Vec::new(),
            });
            if descriptors {
                data.descriptors.push(DescriptorInfo {
                    descriptor: "pkh()".into(),
                    timestamp: 0,
                    active: true,
                    internal: None,
                    range: Some((0, 999)),
                    next_index: Some(0),
                    coinjoin: false,
                });
            }
        });
    }
    let passphrase = SecretBytes::new(b"test pass".to_vec());
    rig.loader.fake("e").unwrap().encrypt(&passphrase).unwrap();
}

fn text(v: &UniValue) -> &str {
    v.get_str().unwrap()
}

/// Asks `server` every call of the recording `name` and compares the replies: how many calls there
/// were, and how many the fake did not model.
pub(crate) fn compare(name: &str, server: &RpcServer, tip: &str) -> (usize, usize) {
    let path = format!("{}/tests/data/wallet/{name}", env!("CARGO_MANIFEST_DIR"));
    let file = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
    let (mut calls, mut not_modelled, mut wrong) = (0, 0, String::new());
    for line in std::io::BufReader::new(file).lines() {
        let call = UniValue::read(line.unwrap().as_bytes()).unwrap();
        let [wallet, method, params, want] = values(&call)[..] else {
            panic!("a call has four parts");
        };
        let request = JsonRpcRequest {
            uri: match text(wallet) {
                "" => "/".into(),
                name => format!("/wallet/{name}"),
            },
            method: text(method).into(),
            params: UniValue::read(text(params).as_bytes()).unwrap(),
            ..JsonRpcRequest::default()
        };
        let have = server.execute(&request).map(|v| v.write()).map_err(|e| {
            let message = member(&e.to_object(), "message").unwrap().get_str().unwrap().to_owned();
            (e.code(), message)
        });
        calls += 1;
        let (Ok(reply) | Err((_, reply))) = &have;
        if reply.contains("not modelled by the fake") {
            not_modelled += 1;
            continue;
        }
        let want = match member(want, "result") {
            Some(result) => Ok(text(result).replace(GENESIS, tip)),
            None => Err((
                get_int_i32(member(want, "code").unwrap()).unwrap(),
                // The fake chain estimates no fees.
                text(member(want, "message").unwrap()).replace("1 and 1008", "1 and 0"),
            )),
        };
        if have != want {
            wrong += &format!("{} {} {}\n", text(wallet), text(method), text(params));
            wrong += &format!("  dashd {want:?}\n  here  {have:?}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
    (calls, not_modelled)
}

#[test]
fn replies_are_dashds() {
    let rig = Rig::new();
    wallets(&rig);
    let tip = rig.ctx.chain.tip().expect("it has its genesis block").hash.to_string();
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_wallet_commands(&server, Arc::new(rig.ctx));
    server.start();
    server.set_warmup_finished();
    assert_eq!(compare("replies.jsonl.gz", &server, &tip), (1615, NOT_MODELLED));
}
