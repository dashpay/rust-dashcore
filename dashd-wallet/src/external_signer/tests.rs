use std::path::PathBuf;

use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxType};
use dash_types::Numeric as _;

use super::*;

/// Core's `run_command` (`test/system_tests.cpp:28`).
#[test]
fn a_command_gives_its_first_line_as_json() {
    let run = run_command_parse_json;
    let success = |v: UniValue| assert!(find(&v, "success").is_true(), "{}", v.write());
    assert!(run("", "").expect("no command").is_null());
    success(run("echo {\"success\": true}", "").expect("echo"));
    success(run("cat", "{\"success\": true}\nmore").expect("cat"));
    assert_eq!(run("invalid_command", "").unwrap_err(), "execve failed: No such file or directory");
    assert_eq!(
        run("false", "").unwrap_err(),
        "RunCommandParseJSON error: process(false) returned 1: \n"
    );
    let failing = Script::new("echo first; echo second >&2; exit 2");
    let command = failing.command();
    assert_eq!(
        run(&command, "").unwrap_err(),
        format!("RunCommandParseJSON error: process({command}) returned 2: second\n")
    );
    assert_eq!(run("echo {", "").unwrap_err(), "Unable to parse JSON: {");
}

/// A command that prints more than a pipe holds before it reads, one that never reads, and one
/// that a signal ends.
#[test]
fn a_command_may_read_late_or_never() {
    let script = Script::new("head -c 300000 /dev/zero | tr '\\0' ' ' >&2; cat");
    let input = format!("\"{}\"", "a".repeat(300_000));
    let echoed = run_command_parse_json(&script.command(), &input).expect("both sides drained");
    assert_eq!(echoed.get_val_str().len(), 300_000);
    assert!(run_command_parse_json("echo 1", &input).is_ok());
    let killed = Script::new("kill -9 $$");
    assert!(
        run_command_parse_json(&killed.command(), "").unwrap_err().ends_with(" returned 9: \n")
    );
}

/// A shell script in a directory of its own, run through `sh`.
struct Script(tempfile::TempDir);

impl Script {
    fn new(text: &str) -> Script {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::write(dir.path().join("signer"), text).expect("written");
        Script(dir)
    }

    /// Prints `json` whatever it is asked, and keeps its arguments and input in `asked`.
    fn answering(json: &str) -> Script {
        let script = Script::new("");
        let file = |name| script.path(name).display().to_string();
        let text = format!("echo \"$*\" > {0}\ncat >> {0}\ncat {1}\n", file("asked"), file("json"));
        std::fs::write(script.path("json"), json).expect("written");
        std::fs::write(script.path("signer"), text).expect("written");
        script
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self) -> String {
        format!("sh {}", self.path("signer").display())
    }

    fn asked(&self) -> String {
        std::fs::read_to_string(self.path("asked")).expect("it ran")
    }

    fn signer(&self) -> ExternalSigner {
        ExternalSigner {
            command: self.command(),
            chain: "regtest".into(),
            fingerprint: "00000001".into(),
            name: String::new(),
        }
    }
}

#[test]
fn enumerate_reads_the_list_as_core_does() {
    let list = |json: &str| {
        let script = Script::answering(json);
        let found = ExternalSigner::enumerate(&script.command(), "regtest");
        assert_eq!(script.asked(), "enumerate\n");
        let quoted = format!("'{}'", script.command());
        found
            .map(|all| all.into_iter().map(|s| (s.fingerprint, s.name)).collect::<Vec<_>>())
            .map_err(|e| e.replace(&quoted, "'cmd'"))
    };
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(
        list(r#"[{"fingerprint": "00000001", "type": "trezor", "model": "trezor_t"}]"#),
        Ok(vec![pair("00000001", "trezor_t")])
    );
    assert_eq!(
        list(r#"[{"fingerprint":"a","model":1},{"fingerprint":"a"},{"fingerprint":"b"}]"#),
        Ok(vec![pair("a", "")]),
        "the list ends at a repeated fingerprint"
    );
    for (json, text) in [
        ("{}", "'cmd' received invalid response, expected array of signers"),
        (r#"[{"error": "no device"}]"#, "'cmd' error: no device"),
        (r#"[{"error": 5}]"#, "'cmd' error"),
        ("[{}]", "'cmd' received invalid response, missing signer fingerprint"),
        ("[1]", "'cmd' received invalid response, missing signer fingerprint"),
        (r#"[{"fingerprint": 5}]"#, "JSON value of type number is not of expected type string"),
    ] {
        assert_eq!(list(json).unwrap_err(), text);
    }
}

#[test]
fn exactly_one_device_must_be_connected() {
    let connected = |json: &str| {
        ExternalSigner::connected(&Script::answering(json).command(), "main")
            .map(|signer| signer.fingerprint)
    };
    assert_eq!(connected(r#"[{"fingerprint":"a"}]"#), Ok("a".into()));
    for (json, text) in [
        ("[]", "GetExternalSigner: No external signers found"),
        (
            r#"[{"fingerprint":"a"},{"fingerprint":"b"}]"#,
            "GetExternalSigner: More than one external signer found. Please connect only one at \
             a time.",
        ),
    ] {
        assert_eq!(connected(json).unwrap_err(), text);
    }
    assert_eq!(
        ExternalSigner::connected("", "main").unwrap_err(),
        "GetExternalSigner: restart dashd with -signer=<cmd>"
    );
}

#[test]
fn the_device_is_asked_as_core_asks_it() {
    let script = Script::answering(r#"{"receive": ["r"], "internal": ["i", 1]}"#);
    let signer = script.signer();
    signer.display_address("pkh(02aa)#check").expect("shown");
    assert_eq!(
        script.asked(),
        "--fingerprint 00000001 --chain regtest displayaddress --desc pkh(02aa)#check\n"
    );
    assert_eq!(
        signer.descriptors(0),
        Ok(vec![("r".into(), false), ("i".into(), true), ("1".into(), true)])
    );
    assert_eq!(
        script.asked(),
        "--fingerprint 00000001 --chain regtest getdescriptors --account 0\n"
    );
    assert_eq!(
        Script::answering(r#"{"receive": []}"#).signer().descriptors(0).unwrap_err(),
        "SetupDescriptorScriptPubKeyMans: Unexpected result"
    );
}

/// A PSBT with one input, whose key comes from the device `fingerprint`.
fn psbt(fingerprint: [u8; 4]) -> Psbt {
    let input = TxIn::new(OutPoint::new(TxHash::from_lendian([1; 32]), 0), Vec::new().into(), 0);
    let tx = Transaction::new(2, TxType::Spend, vec![input], Vec::new(), 0, Vec::new());
    let mut psbt = Psbt::new(tx);
    let origin = KeyOrigin {
        fingerprint,
        path: vec![0],
    };
    psbt.inputs[0].hd_keypaths.insert(vec![2; 33], origin);
    psbt
}

#[test]
fn a_psbt_is_signed_by_the_device_that_has_a_key() {
    let ours = psbt([0, 0, 0, 1]);
    let sent = encode_base64(&ours.to_bytes());
    let mut signed = ours.clone();
    signed.inputs[0].final_script_sig = vec![0x51];
    let script =
        Script::answering(&format!(r#"{{"psbt": "{}"}}"#, encode_base64(&signed.to_bytes())));
    let result = script.signer().sign_transaction(&ours).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(result.to_bytes(), signed.to_bytes());
    assert_eq!(
        script.asked(),
        format!("--stdin --fingerprint 00000001 --chain regtest\nsigntx {sent}")
    );

    let refused =
        |json: &str, psbt: &Psbt| match Script::answering(json).signer().sign_transaction(psbt) {
            Ok(_) => panic!("signed"),
            Err(e) => e,
        };
    let other = psbt([0, 0, 0, 2]);
    for (json, psbt, text) in [
        (
            "{}",
            &other,
            format!(
                "Signer fingerprint 00000001 does not match any of the inputs:\n{}",
                encode_base64(&other.to_bytes())
            ),
        ),
        (r#"{"error": "denied", "psbt": ""}"#, &ours, "denied".into()),
        ("[]", &ours, "Unexpected result from signer".into()),
        (r#"{"psbt": "!"}"#, &ours, "TX decode failed invalid base64".into()),
    ] {
        assert_eq!(refused(json, psbt), SignError::Refused(text));
    }
    assert!(matches!(refused("{", &ours), SignError::Command(_)));
}
