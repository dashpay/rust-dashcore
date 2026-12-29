//! rdashd for a Mac hashes headers with the AES code of base-sdk's `dash-pow` (BL-1374), which
//! `dash-pow`'s `portable` feature would take out of the build without an error.

use std::process::Command;

const PORTABLE: &str = "dash-pow feature \"portable\"";

/// `cargo tree`, inverted on `dash-pow`: the features rdashd builds it with on `target`, under
/// that target's default flags whatever this build's are.
fn tree(target: &str) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["tree", "--locked", "--offline", "-p", "rdashd", "--target", target])
        .args(["-e", "normal,features", "-i", "dash-pow"])
        .env("CARGO_ENCODED_RUSTFLAGS", "")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
        .output()
        .expect("cargo tree runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn rdashd_for_macs_has_dash_pows_aes() {
    let mac = tree("aarch64-apple-darwin");
    assert!(mac.contains("dash-pow feature \"std\"") && !mac.contains(PORTABLE), "{mac}");
    // Control: a target without AES needs the feature, so the query can show it.
    let linux = tree("aarch64-unknown-linux-gnu");
    assert!(linux.contains(PORTABLE), "{linux}");
}
