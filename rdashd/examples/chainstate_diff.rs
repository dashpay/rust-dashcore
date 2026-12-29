//! Compares two rdashd chainstates at one tip, or counts the rows of a stopped dashd's evo
//! database. For the check of a fast import on a real chain (CH6b, M6 exit 3):
//!
//! ```text
//! cargo run --release -p rdashd --example chainstate_diff -- compare <a>/testnet3 <b>/testnet3 -testnet
//! cargo run --release -p rdashd --example chainstate_diff -- evo-rows <dashd's>/testnet3
//! ```
//!
//! Both nodes must be stopped. `compare` takes the options the nodes choose their chain with, as
//! regtest's activation heights. It exits with 0 only when the chainstates are equal and not empty;
//! `dashd_chainstate::import::compare` says what may differ.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use dash_args::ArgsManager;
use dash_coreimport::evo_rows::{CoreEvoDb, EvoRow};
use dashd_chainstate::chain::RecordingAbort;
use dashd_chainstate::import::compare::{block_tree, evo, exact};
use dashd_chainstate::store::{CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, Meta};
use dashd_node::init::params::select_params;
use dashd_node::init::setup_server_args;
use dashd_store::{RocksConfig, RocksEngine};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn open(net: &Path) -> Result<GuardedEngine<RocksEngine>> {
    let dir = net.join("chainstate");
    // `RocksEngine::open` makes a missing one.
    if !dir.is_dir() {
        return Err(format!("no {}", dir.display()).into());
    }
    let (engine, _) = RocksEngine::open(&dir, &CHAINSTATE_SCHEMA, &RocksConfig::default())?;
    Ok(GuardedEngine::new(engine, GlobalFailStop::default(), Arc::new(RecordingAbort::default())))
}

fn compare(a: &Path, b: &Path, options: &[&str]) -> Result<bool> {
    let args = ArgsManager::new();
    setup_server_args(&args);
    let argv = [&["rdashd"], options].concat();
    args.parse_parameters(&argv)?;
    let params = select_params(&args, &args.get_chain_name()?)?.chain;
    let (a, b) = (open(a)?, open(b)?);
    for (side, db) in [("a", &a), ("b", &b)] {
        let meta = Meta::read(db).map_err(|e| format!("{side}: {e:?}"))?;
        println!("{side}: tip {:?}, evo tip {:?}", meta.tip, meta.evo_tip);
    }
    let mut equal = true;
    for (part, diff) in [
        ("coins", exact(&a, &b, &["coins"])?),
        ("block tree", block_tree(&a, &b)?),
        ("evo", evo(&a, &b, &params)?),
    ] {
        println!("{part}: {} rows compared, {} differ", diff.compared, diff.differences);
        for line in &diff.described {
            println!("  {line}");
        }
        // Two empty stores are no proof.
        equal &= diff.is_equal() && diff.compared > 0;
    }
    Ok(equal)
}

fn evo_rows(net: &Path) -> Result<()> {
    let db = CoreEvoDb::open(&net.join("evodb"))?;
    let mut counts = BTreeMap::<_, u64>::new();
    let mut rows = db.rows()?;
    while let Some(row) = rows.next_row()? {
        let kind = match row {
            EvoRow::ListDiff {
                ..
            } => "list diffs",
            EvoRow::ListSnapshot {
                ..
            } => "stored lists",
            EvoRow::Mined {
                ..
            } => "mined commitments",
            EvoRow::MinedAt {
                ..
            } => "mined commitments by height",
            EvoRow::QuorumSnapshot {
                ..
            } => "quorum snapshots",
            EvoRow::CreditPool {
                ..
            } => "credit pools",
            EvoRow::Signals {
                legacy: true,
                ..
            } => "signals, old form",
            EvoRow::Signals {
                legacy: false,
                ..
            } => "signals",
        };
        *counts.entry(kind).or_default() += 1;
    }
    for (kind, count) in counts {
        println!("{kind}: {count}");
    }
    Ok(())
}

fn main() -> Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let equal = match args[..] {
        ["compare", a, b, ref options @ ..] => compare(Path::new(a), Path::new(b), options)?,
        ["evo-rows", net] => evo_rows(Path::new(net)).map(|()| true)?,
        _ => return Err(
            "usage: compare <net dir> <net dir> [<chain option>...] | evo-rows <dashd's net dir>"
                .into(),
        ),
    };
    Ok(if equal {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
