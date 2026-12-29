//! `rdash-cli tx` against the stock `dash-tx`, and `rdash-cli util` against `dash-util`: the parts
//! of the command line that Core's own cases (`tests/tools.rs`) leave out, each compared byte for
//! byte.

use std::path::Path;

use dash_core_vectors::univalue::UniValue;

use crate::support::{Invocation, Matrix, Tools, describe, run};

/// The secp256k1 generator, compressed.
const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TXID: &str = "4d49a71ec9da436f71ec4ee231d04f292a29cd316f598bb7068feccabdc59485";
/// The secret key 1, whose public key is the generator, as mainnet's WIF.
const KEY_MAIN: &str = "XBHddvWWiMu3nZhhpTXBQWJMmdz5JNKJD85b9fgKAckCT2coW3Y4";

struct Rows<'a> {
    m: &'a Matrix,
    t: &'a Tools,
    home: &'a Path,
    work: &'a Path,
}

impl Rows<'_> {
    fn row(&self, tool: &'static str, args: &[&str], stdin: &[u8], code: i32) -> Vec<u8> {
        let ours = [&[tool], args].concat();
        let ours = run(&self.t.rdash, self.home, &Invocation::new(ours).stdin(stdin));
        let stock = self.t.stock.with_file_name(format!("dash-{tool}"));
        let stock = run(&stock, self.home, &Invocation::new(args).stdin(stdin));
        let pass = ours == stock && stock.code == Some(code);
        let detail = format!(
            "expected exit code {code}\n{}{}",
            describe("rdash", &ours),
            describe("stock", &stock)
        );
        self.m.record_named(tool, args.join(" "), pass, detail);
        stock.stdout
    }

    fn tx(&self, args: &[&str], code: i32) -> String {
        String::from_utf8(self.row("tx", args, b"", code)).unwrap().trim_end().to_owned()
    }

    fn create(&self, args: &[&str], code: i32) -> String {
        self.tx(&[&["-create"], args].concat(), code)
    }
}

pub fn rows(m: &Matrix, t: &Tools, home: &Path, work: &Path) {
    let r = Rows {
        m,
        t,
        home,
        work,
    };
    command_line(&r);
    numbers(&r);
    outputs(&r);
    scripts(&r);
    registers(&r);
    signing(&r);
    json(&r);
    util(&r);
}

fn command_line(r: &Rows<'_>) {
    for tool in ["tx", "util"] {
        for args in [&["-version"][..], &["-help"], &["-?"], &["-h"], &["-version", "-help"]] {
            r.row(tool, args, b"", 0);
        }
        for args in [&["-nope"][..], &["-version=0", "-nope=1"], &["-help-debug", "-help"]] {
            r.row(tool, args, b"", 1);
        }
        r.row(tool, &[], b"", 1);
    }
    for net in [&["-chain=none"][..], &["-regtest", "-testnet"]] {
        r.tx(&[net, &["-create"]].concat(), 1);
        r.row("util", &[net, &["grind", "00"]].concat(), b"", 1);
    }
    for net in ["-chain=devnet", "-devnet", "-devnet=", "-nodevnet", "-chain=regtest"] {
        r.tx(&[net, "-create"], 0);
        r.row("util", &[net, "grind", "00"], b"", 1);
    }
    for args in [&["-printcrashinfo"][..], &["-printcrashinfo=zz"], &["-printcrashinfo=mfrgg==="]] {
        r.tx(args, 0);
    }
    r.create(&[], 0);
    r.create(&["-txid"], 0);
    r.create(&["-json", "-txid"], 0);
    r.create(&["-nojson", "-txid=0"], 0);
    // Options end at the first argument that is not one.
    r.create(&["locktime=1", "-json"], 1);
    for args in [&["-json"][..], &["-create=0"], &["-"], &["", "locktime=1"], &["zz"], &["00"]] {
        r.tx(args, 1);
    }
    let blank = r.create(&["locktime=5"], 0);
    r.row("tx", &["-", "nversion=1"], format!(" \t{blank}\r\n").as_bytes(), 0);
    r.row("tx", &["-"], format!("{blank}\0").as_bytes(), 1);
    r.row("tx", &["-"], &[0xff, 0xfe], 1);
    r.tx(&[&format!("{blank}00")], 1);
    r.tx(&["-create", &blank], 1);
    for command in ["", "=", "nope", "nope=1", "IN=1", "locktime", "in", "sign", "load", "set"] {
        r.create(&[command], 1);
    }
}

fn numbers(r: &Rows<'_>) {
    for (value, code) in [
        ("0", 0),
        ("+7", 0),
        ("007", 0),
        ("-0", 0),
        ("4294967295", 0),
        ("4294967296", 1),
        ("-1", 1),
        ("+-1", 1),
        ("+-0", 1),
        ("++1", 1),
        (" 1", 1),
        ("1 ", 1),
        ("0x1", 1),
        ("1.0", 1),
        ("99999999999999999999", 1),
        ("1=2", 1),
    ] {
        r.create(&[&format!("locktime={value}")], code);
    }
    for (value, code) in [("1", 0), ("3", 0), ("+2", 0), ("0", 1), ("4", 1), ("-1", 1), ("", 1)] {
        r.create(&[&format!("nversion={value}")], code);
    }
    let vin = |rest: &str| format!("in={TXID}{rest}");
    for (rest, code) in [
        (":0", 0),
        (":+1", 0),
        (":222222", 0),
        (":222223", 1),
        (":-1", 1),
        (":", 1),
        ("", 1),
        (":0:", 1),
        (":0:1", 0),
        (":0: 1 ", 0),
        (":0:+1", 1),
        (":0:-0", 1),
        (":0:-1", 1),
        (":0:4294967295", 0),
        (":0:4294967296", 1),
        (":0:5:what", 0),
        ("0:0", 1),
    ] {
        r.create(&[&vin(rest)], code);
    }
    r.create(&[&format!("in={}:0", TXID.to_uppercase())], 0);
    r.create(&[&format!("in=0x{}:0", &TXID[2..])], 1);
    let two = [vin(":0"), vin(":1"), "outdata=00".into(), "outdata=01".into()];
    let two: Vec<&str> = two.iter().map(String::as_str).collect();
    for command in ["delin", "delout"] {
        for (value, code) in [("0", 0), ("1", 0), ("+1", 0), ("2", 1), ("-1", 1), ("", 1), ("x", 1)]
        {
            r.create(&[&two[..], &[&format!("{command}={value}")]].concat(), code);
        }
    }
}

fn outputs(r: &Rows<'_>) {
    for (value, code) in [
        ("0", 0),
        ("1", 0),
        (".5", 0),
        ("1.", 0),
        (".", 0),
        (" 1.5 ", 0),
        ("0.123456789", 1),
        ("0.12345678", 0),
        ("21000000", 0),
        ("21000000.00000001", 1),
        ("00000000001", 1),
        ("-1", 1),
        ("1e2", 1),
        ("1,5", 1),
    ] {
        r.create(&[&format!("outdata={value}:00")], code);
    }
    for (arg, code) in [
        ("outdata=", 1),
        ("outdata=:00", 1),
        ("outdata=1:", 1),
        ("outdata=1:0", 1),
        ("outdata=1:00:00", 1),
        ("outdata=DEADbeef", 0),
    ] {
        r.create(&[arg], code);
    }
    r.create(&[&format!("outdata={}", "ab".repeat(300))], 0);

    let addresses = [
        ("-chain=main", "XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE"),
        ("-chain=main", "7d5vJtfDixGnEFRNcVSRarmaCBZeScHACn"),
        ("-testnet", "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"),
        ("-regtest", "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"),
        ("-devnet=x", "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"),
        ("-regtest", "8q6jGDZ5rVfQgYqdgkSP3Eaw5hLUXD8Nyi"),
    ];
    for (chain, address) in addresses {
        for net in ["-chain=main", "-testnet", "-regtest", "-devnet=x"] {
            let arg = format!("outaddr=1:{address}");
            let out = run(
                &r.t.stock.with_file_name("dash-tx"),
                r.home,
                &Invocation::new([net, "-create", &arg]),
            );
            assert!(net != chain || out.code.is_some());
            r.tx(&[net, "-create", &arg], out.code.unwrap());
        }
    }
    for arg in ["outaddr=1", "outaddr=1:a:b", "outaddr=:a", "outaddr=1:"] {
        r.create(&[arg], 1);
    }

    let hybrid = "0679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
                  483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    let full = format!("04{}", &hybrid[2..]);
    let spaced = format!(" {} {}", &G[..2], &G[2..]);
    for (rest, code) in [
        (G.to_owned(), 0),
        (format!("{G}:S"), 0),
        (format!("{G}:xSx"), 0),
        (format!("{G}:s"), 0),
        (format!("{G}:"), 0),
        (format!("{G}:S:S"), 1),
        (full, 0),
        (hybrid.to_owned(), 0),
        (spaced, 0),
        (format!("{G}00"), 1),
        (format!("05{}", &G[2..]), 1),
        (format!("02{}", "ff".repeat(32)), 1),
        (G[..64].to_owned(), 1),
        ("zz".to_owned(), 1),
        (String::new(), 1),
    ] {
        r.create(&[&format!("outpubkey=0.1:{rest}")], code);
    }
    r.create(&["outpubkey=1"], 1);

    let keys = |n: usize| vec![G; n].join(":");
    for (rest, code) in [
        (format!("1:1:{G}"), 0),
        (format!(" 1 : 2 :{}", keys(2)), 0),
        (format!("2:3:{}:S", keys(3)), 0),
        (format!("2:3:{}:x", keys(3)), 0),
        (format!("16:16:{}", keys(16)), 0),
        (format!("17:20:{}", keys(20)), 0),
        // Over the 520 bytes of a P2SH script.
        (format!("15:16:{}:S", keys(16)), 1),
        (format!("1:21:{}", keys(21)), 1),
        (format!("0:1:{G}"), 1),
        (format!("2:1:{G}"), 1),
        (format!("1:0:{G}"), 1),
        (format!("+1:1:{G}"), 1),
        (format!("1:2:{G}"), 1),
        (format!("1:1:{G}:S:S"), 1),
        (format!("1:4294967295:{G}"), 1),
        ("1:1:00".to_owned(), 1),
        ("1:1".to_owned(), 1),
        ("1".to_owned(), 1),
    ] {
        r.create(&[&format!("outmultisig=1:{rest}")], code);
    }
}

fn scripts(r: &Rows<'_>) {
    for (script, code) in [
        ("", 0),
        (" \t\n", 0),
        ("0 1 16 17 -1 -2 127 128 255 256 -128 -129", 0),
        ("4294967295 -4294967295 007 -0", 0),
        ("4294967296", 1),
        ("-4294967296", 1),
        ("99999999999999999999", 1),
        ("0x51 0x0102 'abc' '' 'a'", 0),
        ("DUP OP_HASH160 0x14 EQUALVERIFY CHECKSIG RESERVED NOP CHECKDATASIGVERIFY SPLIT", 0),
        ("NOP2", 1),
        ("OP_1", 1),
        ("PUSHDATA1", 1),
        ("0x", 1),
        ("0x5", 1),
        ("0X51", 1),
        ("'", 1),
        ("-", 1),
        ("+1", 1),
        ("dup", 1),
        ("OP_UNKNOWN", 1),
        ("INVALIDOPCODE", 1),
    ] {
        r.create(&[&format!("outscript=0:{script}")], code);
    }
    // Every byte's name, with and without its prefix.
    for op in 0..=255u8 {
        let name = dash_consensus::script::opcodes::op_name(op);
        if let Some(short) = name.strip_prefix("OP_") {
            let known = op == 0x50 || (0x61..=0xbb).contains(&op) && short != "UNKNOWN";
            r.create(&[&format!("outscript=0:{name} {short}")], i32::from(!known));
        }
    }
    let raw = |n: usize| format!("0x{}", "51".repeat(n));
    for (script, code) in [
        (raw(10_000), 0),
        (raw(10_001), 1),
        (format!("{}:S", raw(520)), 0),
        (format!("{}:S", raw(521)), 1),
        (format!("{}:x", raw(521)), 0),
        // A fourth part turns the flags off.
        ("DUP:S:S".to_owned(), 0),
        ("DUP:S".to_owned(), 0),
        ("DUP:".to_owned(), 0),
    ] {
        r.create(&[&format!("outscript=0:{script}")], code);
    }
    r.create(&["outscript=0"], 1);
    r.create(&["outscript=:DUP"], 1);
}

fn registers(r: &Rows<'_>) {
    let file = |name: &str, bytes: &[u8]| {
        let path = r.work.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.display().to_string()
    };
    for (path, code) in [
        (file("good.json", b" [1, {\"a\": null}] \n"), 0),
        (file("scalar.json", b"1"), 0),
        (file("bad.json", b"[1"), 1),
        (file("nul.json", b"[1]\0"), 1),
        (file("bytes.json", b"[\"\xff\"]"), 1),
        (file("empty.json", b""), 1),
        (file("with:colon=.json", b"[]"), 0),
        (r.work.display().to_string(), 1),
        (r.work.join("missing.json").display().to_string(), 1),
    ] {
        r.create(&[&format!("load=x:{path}")], code);
    }
    for (value, code) in [
        ("x:[]", 0),
        ("x:{\"a\":\"b:c=d\"}", 0),
        ("x: 1", 0),
        ("x:", 1),
        (":[]", 1),
        ("x", 1),
        ("x:nope", 1),
    ] {
        r.create(&[&format!("set={value}")], code);
        r.create(&[&format!("load={value}")], 1);
    }
}

fn signing(r: &Rows<'_>) {
    let keys = |keys: &[&str]| {
        let keys: Vec<String> = keys.iter().map(|k| format!("\"{k}\"")).collect();
        format!("set=privatekeys:[{}]", keys.join(","))
    };
    let one = keys(&[KEY_MAIN]);
    let vin = format!("in={TXID}:0");
    let hash = "751e76e8199196d454941c45d1b3a323f1433bd6";
    let p2pkh = format!("76a914{hash}88ac");
    let p2pk = format!("21{G}ac");
    let multisig = format!("5121{G}21{G}52ae");
    let hash = |script: &str| {
        let script = r.create(&[&format!("outscript=0:0x{script}:S")], 0);
        // The P2SH output is what precedes the lock time.
        script[script.len() - 8 - 46..script.len() - 8].to_owned()
    };
    let prev = |script: &str, more: &str| {
        format!("{{\"txid\":\"{TXID}\",\"vout\":0,\"scriptPubKey\":\"{script}\"{more}}}")
    };
    let set = |prevs: &str| format!("set=prevtxs:{prevs}");
    let sign = |sets: &[&str], flags: &str, code: i32| {
        let tx = [&[vin.as_str(), "outdata=00"], sets, &[flags]].concat();
        r.create(&tx, code)
    };

    for script in [&p2pkh, &p2pk, &multisig, "51", "6a", "a9147b7b", ""] {
        let code = i32::from(script.is_empty());
        sign(&[&one, &set(&format!("[{}]", prev(script, "")))], "sign=ALL", code);
    }
    for flags in [
        "sign",
        "sign=",
        "sign=ALL",
        "sign=NONE",
        "sign=SINGLE",
        "sign=ALL|ANYONECANPAY",
        "sign=NONE|ANYONECANPAY",
        "sign=SINGLE|ANYONECANPAY",
    ] {
        let prevs = set(&format!("[{}]", prev(&p2pkh, "")));
        let signed = sign(&[&one, &prevs], flags, 0);
        // Again over its own result, and with nothing to sign with.
        r.tx(&[&signed, &one, &prevs, flags], 0);
        r.tx(&[&signed, "set=privatekeys:[]", &prevs, flags], 0);
        r.tx(&[&signed, "locktime=9", &one, &prevs, flags], 0);
        // No output at the input's index.
        r.create(&[&vin, &one, &prevs, flags], 0);
    }
    for flags in ["sign=all", "sign=ANYONECANPAY", "sign=1", "sign=ALL|", "sign=DEFAULT"] {
        sign(&[&one, "set=prevtxs:[]"], flags, 1);
    }
    for redeem in [&p2pkh, &p2pk, &multisig] {
        let script = hash(redeem);
        for more in [format!(",\"redeemScript\":\"{redeem}\""), ",\"redeemScript\":\"51\"".into()] {
            sign(&[&one, &set(&format!("[{}]", prev(&script, &more)))], "sign=ALL", 0);
        }
        sign(&[&one, &set(&format!("[{}]", prev(&script, "")))], "sign=ALL", 0);
        for bad in ["\"\"", "\"5\"", "1", "null"] {
            let more = format!(",\"redeemScript\":{bad}");
            sign(&[&one, &set(&format!("[{}]", prev(&script, &more)))], "sign=ALL", 1);
            // Read for a P2SH output only.
            sign(&[&one, &set(&format!("[{}]", prev(&p2pkh, &more)))], "sign=ALL", 0);
        }
    }
    for (amount, code) in [
        ("1", 0),
        ("\"0.5\"", 0),
        ("1e-8", 0),
        ("21000000", 0),
        ("21000001", 1),
        ("-1", 1),
        ("\"x\"", 1),
        ("null", 1),
        ("[]", 1),
        ("0.123456789", 1),
    ] {
        let more = format!(",\"amount\":{amount}");
        sign(&[&one, &set(&format!("[{}]", prev(&p2pkh, &more)))], "sign=ALL", code);
    }

    for (prevs, code) in [
        ("1".to_owned(), 0),
        ("null".to_owned(), 0),
        ("\"x\"".to_owned(), 0),
        (format!("{{\"a\":{}}}", prev(&p2pkh, "")), 0),
        ("[1]".to_owned(), 1),
        ("[[]]".to_owned(), 1),
        ("[{}]".to_owned(), 1),
        (prev(&p2pkh, ""), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":0}}]"), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"scriptPubKey\":\"51\"}}]"), 1),
        ("[{\"vout\":0,\"scriptPubKey\":\"51\"}]".to_owned(), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":\"0\",\"scriptPubKey\":\"51\"}}]"), 1),
        ("[{\"txid\":\"00\",\"vout\":0,\"scriptPubKey\":\"51\"}]".to_owned(), 1),
        ("[{\"txid\":\"a\\u0000b\",\"vout\":0,\"scriptPubKey\":\"51\"}]".to_owned(), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":-1,\"scriptPubKey\":\"51\"}}]"), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":1.5,\"scriptPubKey\":\"51\"}}]"), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":1e1,\"scriptPubKey\":\"51\"}}]"), 1),
        (format!("[{{\"txid\":\"{TXID}\",\"vout\":2147483648,\"scriptPubKey\":\"51\"}}]"), 1),
        (format!("[{}]", prev("5", "")), 1),
        (format!("[{}]", prev("zz", "")), 1),
        // The same output twice, with one script and with two.
        (format!("[{0},{0}]", prev(&p2pkh, "")), 0),
        (format!("[{},{}]", prev(&p2pkh, ""), prev(&p2pk, "")), 1),
        // An unspendable output is not kept, so another script may follow it.
        (format!("[{},{}]", prev("6a51", ""), prev(&p2pkh, "")), 0),
        (format!("[{},{}]", prev(&p2pkh, ""), prev("6a51", "")), 1),
    ] {
        sign(&[&one, &set(&prevs)], "sign=ALL", code);
    }
    for value in ["1", "null", "\"x\"", "{}", "[]"] {
        sign(&[&format!("set=privatekeys:{value}"), "set=prevtxs:[]"], "sign=ALL", 0);
    }
    for value in ["[1]", "[\"\"]", "[\"x\"]", "[null]"] {
        sign(&[&format!("set=privatekeys:{value}"), "set=prevtxs:[]"], "sign=ALL", 1);
    }
    sign(&["set=prevtxs:[]"], "sign=ALL", 1);
    sign(&[&one], "sign=ALL", 1);
    signing_more(r);
    // Another network's key.
    r.tx(&["-testnet", "-create", &vin, &one, "set=prevtxs:[]", "sign=ALL"], 1);
}

/// Several inputs and keys, signed in one run or in several.
fn signing_more(r: &Rows<'_>) {
    /// The secret key 2 and its public key.
    const KEY_2: &str = "XBHddvWWiMu3nZhhpTXBQWJMmdz5JNKJD85b9fgKAckCTXYFpPZ6";
    const G2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    /// The secret key 1 for its uncompressed public key.
    const KEY_FULL: &str = "7qYrzJZWqnyCWMYswFcqaRJypGdVceudXPSxmZKsngN7fyo7aAV";
    let full = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
                483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    let keys = |keys: &[&str]| format!("set=privatekeys:[\"{}\"]", keys.join("\",\""));
    let prevs = |scripts: &[&str]| {
        let coin = |(n, script): (usize, &&str)| {
            format!("{{\"txid\":\"{TXID}\",\"vout\":{n},\"scriptPubKey\":\"{script}\"}}")
        };
        let coins: Vec<String> = scripts.iter().enumerate().map(coin).collect();
        format!("set=prevtxs:[{}]", coins.join(","))
    };
    let vins: Vec<String> = (0..3).map(|n| format!("in={TXID}:{n}")).collect();
    let vins: Vec<&str> = vins.iter().map(String::as_str).collect();
    let p2pkh = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
    let (p2pk, p2pk_2, p2pk_full) =
        (format!("21{G}ac"), format!("21{G2}ac"), format!("41{full}ac"));

    // The third input has no coin. The second has an output of its index or not.
    for flags in ["ALL", "NONE", "SINGLE", "ALL|ANYONECANPAY", "SINGLE|ANYONECANPAY"] {
        let sign = format!("sign={flags}");
        for outs in [&["outdata=00"][..], &["outdata=00", "outdata=01"]] {
            let sets = [&keys(&[KEY_MAIN, KEY_2]), &prevs(&[p2pkh, &p2pk_2]), sign.as_str()];
            r.create(&[&vins[..], outs, &sets].concat(), 0);
        }
    }
    let object = format!("set=privatekeys:{{\"a\":\"{KEY_2}\",\"b\":\"{KEY_MAIN}\"}}");
    for keys in [object, keys(&[KEY_FULL]), keys(&[KEY_FULL, KEY_MAIN])] {
        let coins = prevs(&[p2pkh, &p2pk_2, &p2pk_full]);
        r.create(&[&vins[..], &["outdata=00", &keys, &coins, "sign=ALL"]].concat(), 0);
    }

    // Two keys of a multisig output, one after the other and the hash types not the same.
    let multisig = format!("5221{G}21{G2}21{G}53ae");
    for script in [multisig, format!("5221{G2}21{G}52ae")] {
        for flags in [["sign=ALL", "sign=ALL"], ["sign=NONE", "sign=SINGLE|ANYONECANPAY"]] {
            for order in [[KEY_MAIN, KEY_2], [KEY_2, KEY_MAIN]] {
                let run = |tx: &[&str], n: usize| {
                    let sets = [&keys(&[order[n]]), &prevs(&[&script]), flags[n]];
                    r.tx(&[tx, &sets].concat(), 0)
                };
                let half = run(&["-create", vins[0], "outdata=00"], 0);
                let done = run(&[&half], 1);
                // Another hash type after it is complete, and an output that it signed changed.
                run(&[&done], 0);
                run(&[&done, "outdata=01"], 1);
            }
        }
    }
    // An input script that is wrong, and no key for it: Core clears it.
    let signed =
        r.create(&[vins[0], "outdata=00", &keys(&[KEY_MAIN]), &prevs(&[p2pkh]), "sign=ALL"], 0);
    r.tx(&[&signed, "set=privatekeys:[]", &prevs(&[&p2pk]), "sign=ALL"], 0);
    r.tx(&[&signed, &keys(&[KEY_2]), &prevs(&[&p2pk_2]), "sign=ALL"], 0);

    // The payload is part of what a special transaction signs, unless its version is taken away.
    for tx in special_txs() {
        let json = UniValue::parse(&r.tx(&["-json", &tx], 0)).unwrap();
        let Ok(txid) = json.find_value("vin").at(0).find_value("txid").get_str() else {
            continue;
        };
        let coin = |n| format!("{{\"txid\":\"{txid}\",\"vout\":{n},\"scriptPubKey\":\"{p2pkh}\"}}");
        let coins = format!("set=prevtxs:[{},{}]", coin(0), coin(1));
        let sets = [&keys(&[KEY_MAIN]), &coins, "sign=ALL"];
        r.tx(&[&[tx.as_str()], &sets[..]].concat(), 0);
        r.tx(&[&[tx.as_str(), "nversion=2"], &sets[..]].concat(), 0);
    }
}

/// Core's special transactions, one or more of every type.
fn special_txs() -> Vec<String> {
    let list = dash_core_vectors::read_core_text("src/test/data/trivially_valid.json");
    let list = UniValue::parse(&list).unwrap();
    let hex = |case: &UniValue| case.at(3).get_str().ok().map(str::to_owned);
    let txs: Vec<String> =
        list.get_array().unwrap().iter().filter_map(hex).filter(|hex| hex.len() > 20).collect();
    assert!(!txs.is_empty(), "no transactions in trivially_valid.json");
    txs
}

fn json(r: &Rows<'_>) {
    let vin = format!("in={TXID}:0:1");
    let key = format!("outpubkey=1:{G}");
    let multisig = format!("outmultisig=0.5:1:2:{G}:{G}");
    let parts = [
        &vin,
        &key,
        &multisig,
        "outdata=4d65",
        "outscript=2:DUP:S",
        "outaddr=3:XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE",
        "locktime=77",
    ];
    r.tx(&[&["-json", "-create"], &parts[..]].concat(), 0);
    r.tx(&[&["-txid", "-create"], &parts[..]].concat(), 0);
    for (n, chain) in ["-testnet", "-regtest", "-devnet=x"].iter().enumerate() {
        r.tx(&[&["-json", chain, "-create"], &parts[..5 - n]].concat(), 0);
    }
    // Special transactions: Core's own of every type, printed under the legacy BLS scheme.
    for tx in &special_txs() {
        for args in [&["-json", tx][..], &["-txid", tx], &["-testnet", "-json", tx, "nversion=2"]] {
            let out = run(&r.t.stock.with_file_name("dash-tx"), r.home, &Invocation::new(args));
            r.tx(args, out.code.unwrap());
        }
    }
}

fn util(r: &Rows<'_>) {
    let header = |bits: &str| format!("{}{bits}00000000", "01".repeat(72));
    for (args, code) in [
        (vec!["nope".to_owned()], 1),
        (vec!["grind".to_owned()], 1),
        (vec!["grind".to_owned(), "a".into(), "b".into()], 1),
        (vec!["grind".to_owned(), String::new()], 1),
        (vec!["grind".to_owned(), "abc".into()], 1),
        (vec!["grind".to_owned(), header("ffff7f20")[..158].to_owned()], 1),
        // A zero, a negative and an overflowing target.
        (vec!["grind".to_owned(), header("00000000")], 1),
        (vec!["grind".to_owned(), header("ffffff20")], 1),
        (vec!["grind".to_owned(), header("ffff7fff")], 1),
        (vec!["-regtest".to_owned()], 1),
    ] {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        r.row("util", &args, b"", code);
    }
    // The first task to find a nonce wins, so two runs may differ: check ours by its hash.
    for more in ["", "00"] {
        let hex = header("ffff7f20");
        let out =
            run(&r.t.rdash, r.home, &Invocation::new(["util", "grind", &format!("{hex}{more}")]));
        let found = String::from_utf8(out.stdout.clone()).unwrap();
        let bytes = dash_governance::strings::parse_hex(found.trim_end().as_bytes());
        let hash = dash_consensus::hash::x11(&bytes);
        let pass = out.code == Some(0)
            && found.starts_with(&hex[..152])
            && found.len() == 161
            && hash[31] < 0x80;
        r.m.record_named("util", format!("grind{more}"), pass, describe("rdash", &out));
    }
}
