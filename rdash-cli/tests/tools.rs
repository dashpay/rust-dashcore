//! `rdash-cli tx` and `rdash-cli util` over Core's own cases for `dash-tx` and `dash-util`
//! (test/util/data/bitcoin-util-test.json), run as Core's test/util/test_runner.py runs them.

use std::io::Write as _;
use std::process::{Command, Stdio};

use dash_core_vectors::read_core_text;
use dash_core_vectors::univalue::UniValue;

const DATA: &str = "test/util/data";

fn text<'a>(case: &'a UniValue, key: &str) -> Option<&'a str> {
    let value = case.find_value(key);
    (!value.is_null()).then(|| value.get_str().expect("a string"))
}

#[test]
fn core_util_test_cases_pass() {
    let cases = UniValue::parse(&read_core_text(&format!("{DATA}/bitcoin-util-test.json")))
        .expect("Core's file is JSON");
    let cases = cases.get_array().expect("a list of cases");
    assert_eq!(cases.len(), 77);
    let mut failures = Vec::new();
    for case in cases {
        let tool = match text(case, "exec") {
            Some("./dash-tx") => "tx",
            Some("./dash-util") => "util",
            other => panic!("unknown program {other:?}"),
        };
        let args: Vec<&str> = case
            .find_value("args")
            .get_array()
            .unwrap()
            .iter()
            .map(|a| a.get_str().unwrap())
            .collect();
        // `load` reads files by paths relative to the data directory.
        let mut child = Command::new(env!("CARGO_BIN_EXE_rdash-cli"))
            .arg(tool)
            .args(&args)
            .current_dir(dash_core_vectors::core_dir().join(DATA))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = text(case, "input").map(|f| read_core_text(&format!("{DATA}/{f}")));
        // A program that fails first may have closed its input.
        let _ = child.stdin.take().unwrap().write_all(input.unwrap_or_default().as_bytes());
        let out = child.wait_with_output().unwrap();
        let (stdout, stderr) =
            (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap());

        let code = case.find_value("return_code").get_i32().unwrap_or(0);
        let mut problems = Vec::new();
        if out.status.code() != Some(code) {
            problems.push(format!("exit code {:?}, expected {code}", out.status.code()));
        }
        if let Some(file) = text(case, "output_cmp") {
            let expected = read_core_text(&format!("{DATA}/{file}"));
            if stdout != expected {
                problems.push(format!("stdout {stdout:?}, expected {expected:?}"));
            }
        }
        match text(case, "error_txt") {
            Some(error) if !stderr.contains(error) => {
                problems.push(format!("stderr {stderr:?}, expected {error:?}"));
            }
            None if code == 0 && !stderr.is_empty() => {
                problems.push(format!("stderr {stderr:?}, expected none"));
            }
            _ => {}
        }
        if !problems.is_empty() {
            failures.push(format!("{tool} {args:?}: {}", problems.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{} cases failed:\n{}", failures.len(), failures.join("\n"));
}
