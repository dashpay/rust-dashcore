//! Step 11's disk-space checks.

use std::io;
use std::path::Path;

use dash_args::ArgsManager;
use dash_args::strencodings::quoted;
use dash_chain::ChainPolicy;
use dashd_store::flatfile::MIN_DISK_SPACE;

use super::Prune;
use crate::error::InitFailure;
use crate::ui::Ui;

/// The bytes free to this user on a directory's filesystem.
pub(crate) type FreeSpace = dyn Fn(&Path) -> io::Result<u64> + Send;

/// Refuses a start with less than Core's minimum free for the network directory or the blocks
/// directory. On a `first_start` it warns when the blocks directory has no room for the prune
/// target or, unpruned, for the chain's expected size.
// Core: v24.0.7 src/init.cpp:2388-2415, src/util/fs_helpers.cpp:107-113
pub(crate) fn check_disk_space(
    args: &ArgsManager,
    ui: &Ui,
    policy: &ChainPolicy,
    prune: Prune,
    first_start: bool,
    free: &FreeSpace,
) -> Result<(), InitFailure> {
    let has = |dir: &Path, additional: u64| match free(dir) {
        Ok(free) => Ok(free >= MIN_DISK_SPACE.wrapping_add(additional)),
        Err(e) => Err(InitFailure::Exception(
            dash_args::paths::fs_error("cannot get free space", &e, dir).0,
        )),
    };
    let blocks = args.get_blocks_dir_path()?;
    for dir in [&args.get_data_dir_net()?, &blocks] {
        if !has(dir, 0)? {
            let dir = quoted(&dir.to_string_lossy());
            return Err(InitFailure::Error(format!("Error: Disk space is low for {dir}")));
        }
    }
    let expected_gb = policy.assumed_blockchain_size_gb;
    let additional = match prune {
        Prune::Off => expected_gb << 30,
        // Core's target for this mode; its sum with the minimum wraps to a byte less.
        Prune::Manual => u64::MAX,
        Prune::Target(bytes) => bytes,
    };
    if first_start && !has(&blocks, additional)? {
        let dir = quoted(&blocks.to_string_lossy());
        ui.init_warning(&format!(
            "Disk space for {dir} may not accommodate the block files. Approximately \
             {expected_gb} GB of data will be stored in this directory."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use dash_params::Network;

    use super::*;
    use crate::init::{test_args, test_ui};

    const GB: u64 = 1 << 30;

    #[test]
    fn a_first_start_warns_without_room_for_the_blocks() {
        let main = ChainPolicy::new(Network::Main, false);
        let args = test_args(&[]);
        let blocks = args.get_blocks_dir_path().unwrap().display().to_string();
        let warning = format!(
            "Warning: Disk space for \"{blocks}\" may not accommodate the block files. \
             Approximately 62 GB of data will be stored in this directory.\n"
        );
        let target = Prune::Target(GB);
        for (prune, first, free, warns) in [
            (Prune::Off, true, 62 * GB + MIN_DISK_SPACE - 1, true),
            (Prune::Off, true, 62 * GB + MIN_DISK_SPACE, false),
            (Prune::Off, false, MIN_DISK_SPACE, false),
            (target, true, GB + MIN_DISK_SPACE - 1, true),
            (target, true, GB + MIN_DISK_SPACE, false),
            (Prune::Manual, true, MIN_DISK_SPACE, false),
        ] {
            let (ui, stderr) = test_ui();
            check_disk_space(&args, &ui, &main, prune, first, &move |_| Ok(free)).unwrap();
            let expected = if warns {
                vec![warning.clone()]
            } else {
                Vec::new()
            };
            assert_eq!(*stderr.lock().unwrap(), expected, "{prune:?} {first} {free}");
        }
    }

    /// Core reads the network directory's space, then the blocks directory's twice, the second time
    /// for the warning.
    #[test]
    fn the_warning_reads_the_blocks_directory_again() {
        let away = tempfile::tempdir().unwrap();
        let away = away.path().join("a&b");
        std::fs::create_dir(&away).unwrap();
        let args = test_args(&[&format!("-blocksdir={}", away.display())]);
        let blocks = args.get_blocks_dir_path().unwrap();
        let expected = [args.get_data_dir_net().unwrap(), blocks.clone(), blocks.clone()];
        let regtest = ChainPolicy::new(Network::Regtest, false);
        for fails in [false, true] {
            let reads = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&reads);
            let free = move |dir: &Path| {
                let mut seen = seen.lock().unwrap();
                seen.push(dir.to_path_buf());
                match seen.len() {
                    3 if fails => Err(io::Error::from_raw_os_error(2)),
                    3 => Ok(GB),
                    _ => Ok(2 * GB),
                }
            };
            let (ui, stderr) = test_ui();
            let done = check_disk_space(&args, &ui, &regtest, Prune::Target(GB), true, &free);
            assert_eq!(*reads.lock().unwrap(), expected);
            assert_eq!(matches!(done, Err(InitFailure::Exception(_))), fails);
            let named = blocks.display().to_string().replace('&', "&&");
            let warned = stderr.lock().unwrap().iter().any(|l| l.contains(&named));
            assert_eq!(warned, !fails);
        }
    }

    #[test]
    fn an_unreadable_free_space_is_core_s_exception() {
        let args = test_args(&[]);
        let regtest = ChainPolicy::new(Network::Regtest, false);
        let gone = |_: &Path| Err(io::Error::from_raw_os_error(2));
        let failure = check_disk_space(&args, &test_ui().0, &regtest, Prune::Off, true, &gone);
        let dir = args.get_data_dir_net().unwrap().display().to_string();
        let why = if cfg!(windows) {
            "The system cannot find the file specified."
        } else {
            "No such file or directory"
        };
        let text = format!("filesystem error: cannot get free space: {why} [{dir}]");
        assert!(matches!(failure, Err(InitFailure::Exception(e)) if e == text));
    }
}
