//! What a report says of the checkout it ran in.

use std::path::Path;
use std::process::Command;

/// `git args` in the checkout at `repo`.
fn git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("git {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!("git {args:?}: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
}

/// The head of the checkout at `repo`, which has every file as committed.
pub fn clean_head(repo: &Path) -> Result<String, String> {
    let changes = git(repo, &["status", "--porcelain"])?;
    if !changes.is_empty() {
        return Err(format!("the tree has changes:\n{changes}"));
    }
    git(repo, &["rev-parse", "HEAD"])
}
