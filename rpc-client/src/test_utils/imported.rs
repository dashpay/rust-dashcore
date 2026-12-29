//! The Dash Core fixtures as rdashd starts on them: `DASHD_IMPL=rdashd` imports each fixture's
//! chain and wallets with rdashd's own tools, as somebody moving from Dash Core would.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

use super::fs_helpers::copy_dir;
use super::node::NodeImpl;
use super::template::{Template, version_id};

const RDASH_WALLET_MISSING: &str = "RDASH_WALLET_PATH is not set. Build rdash-wallet with rdashd, \
     `cargo build -p rdashd -p rdash-wallet`, and set RDASH_WALLET_PATH to it: \
     `DASHD_IMPL=rdashd` imports the fixtures' wallets with it.";

/// Fills `datadir` from the Dash Core data directory `fixture` for `node_impl`: a copy for dashd,
/// an import for rdashd, run with the network's `chain_args`.
///
/// `RDASHD_FIXTURE_CACHE` names a directory to keep the imports in, each as `name` ([`Template`]) and
/// told apart by the wallet tool's build and the fixture's blocks.
/// Without it every call imports anew, which takes minutes for the 40,000 blocks.
pub(super) fn copy_fixture(
    node_impl: NodeImpl,
    fixture: &Path,
    datadir: &Path,
    name: &str,
    chain_args: &[String],
) {
    if node_impl == NodeImpl::Dashd {
        return copy_dir(fixture, datadir).expect("failed to copy the fixture");
    }
    let rdashd = node_impl.binary().unwrap_or_else(|missing| panic!("{missing}"));
    // Even -version writes a settings file.
    let scratch = TempDir::new().expect("failed to create temp dir");
    let version = run(Command::new(&rdashd)
        .arg(format!("-datadir={}", scratch.path().display()))
        .arg("-version"));
    let line = NodeImpl::Rdashd.version_line();
    assert!(
        version.contains(line),
        "{} is not {:?}: its -version has no `{line}` line. Check RDASHD_PATH.",
        rdashd.display(),
        NodeImpl::Rdashd,
    );
    let wallet_tool =
        std::env::var_os("RDASH_WALLET_PATH").map(PathBuf::from).expect(RDASH_WALLET_MISSING);
    let import = |datadir: &Path| import(&rdashd, &wallet_tool, fixture, datadir, chain_args);

    let Some(cache) = std::env::var_os("RDASHD_FIXTURE_CACHE").map(PathBuf::from) else {
        return import(datadir);
    };
    let blocks = fixture.join("regtest/blocks/blk00000.dat");
    let name = format!("{name}-{}-{}", version_id(&wallet_tool), version_id(&blocks));
    let template = Template::lock(&cache, &rdashd, &name);
    if let Some(partial) = template.missing() {
        import(partial);
        template.keep();
    }
    copy_dir(&template.unlock(), datadir).expect("failed to copy the imported fixture");
}

fn import(
    rdashd: &Path,
    wallet_tool: &Path,
    fixture: &Path,
    datadir: &Path,
    chain_args: &[String],
) {
    fs::create_dir_all(datadir).expect("create the data directory to import into");
    let datadir_arg = format!("-datadir={}", datadir.display());
    run(Command::new(rdashd)
        .args(["-regtest", &datadir_arg])
        .arg(format!("-importcoredatadir={}", fixture.display()))
        // No RPC server: imports may run at the same time.
        .args(["-stopafterblockimport", "-connect=0", "-listen=0", "-server=0"])
        .arg("-printtoconsole=0")
        // Regtest's default walks the whole block index at every block.
        .arg("-checkblockindex=0")
        .args(chain_args));
    run(Command::new(wallet_tool).args(["-regtest", &datadir_arg, "import-core"]).arg(fixture));

    // What the suites expect of the wallets ([`super::WalletFile`]).
    let exported = fixture.join("wallets");
    if exported.exists() {
        copy_dir(&exported, &datadir.join("wallets")).expect("copy the wallets' JSON files");
    }
}

/// Runs `command` and returns its standard output. Panics with all it printed if it fails.
fn run(command: &mut Command) -> String {
    let output = command.output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{command:?}: {}\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout.into_owned()
}
