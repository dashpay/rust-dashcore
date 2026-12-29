//! The `rdash-wallet` binary.

use std::io::IsTerminal as _;

fn main() {
    #[cfg(unix)]
    keep_memory_out_of_core_files();
    let argv: Result<Vec<String>, _> = std::env::args_os().map(|a| a.into_string()).collect();
    #[cfg(unix)]
    let mut out = Output;
    // A console takes no other text than what the library makes of it.
    #[cfg(not(unix))]
    let mut out = std::io::stdout().lock();
    let terminal = std::io::stdout().is_terminal();
    let status = match argv {
        Ok(argv) => rdash_wallet::main_with(&argv, &mut out, terminal),
        Err(_) => {
            eprintln!("Error parsing command line arguments: an argument is not valid UTF-8");
            1
        }
    };
    let status = match synced() {
        Err(e) if status == 0 => {
            eprintln!("Error: cannot write the output: {e}");
            1
        }
        _ => status,
    };
    std::process::exit(status);
}

/// What a wallet has in memory is not for a file that a crash leaves.
#[cfg(unix)]
fn keep_memory_out_of_core_files() {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let _ = setrlimit(Resource::Core, none);
    // The limit is not that of a program that the kernel gives the memory to.
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
}

/// Standard output without the buffer of [`std::io::stdout`], which is never cleared: secret keys
/// are written to it.
#[cfg(unix)]
struct Output;

#[cfg(unix)]
impl std::io::Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(rustix::io::write(rustix::stdio::stdout(), bytes)?)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Syncs an output that is a file: some filesystems report a full disk only then. macOS's sync
/// fails on filesystems that lack it.
#[cfg(target_os = "linux")]
fn synced() -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let file = std::fs::File::from(std::os::fd::AsFd::as_fd(&stdout).try_clone_to_owned()?);
    if file.metadata()?.is_file() {
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn synced() -> std::io::Result<()> {
    Ok(())
}
