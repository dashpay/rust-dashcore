import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import affected_crates
from affected_crates import affected, platform_specific


def package(name, dir, *dependencies):
    return {"name": name, "manifest_path": f"/repo/{dir}/Cargo.toml",
            "dependencies": [{"name": d, "path": f"/repo/{d}"} for d in dependencies]}


METADATA = {"workspace_root": "/repo", "packages": [
    package("hashes", "hashes"),
    package("core", "dash", "hashes"),
    package("wallet", "key-wallet", "core"),
    package("spv", "dash-spv", "wallet"),
    package("rpc", "rpc-client", "core"),
    package("fuzz", "fuzz", "core"),
]}


class AffectedTest(unittest.TestCase):
    def test_a_changed_crate_brings_its_dependents(self):
        self.assertEqual(affected(METADATA, ["key-wallet/src/lib.rs"], []), ["spv", "wallet"])

    def test_dependents_are_followed_transitively(self):
        self.assertEqual(affected(METADATA, ["hashes/src/lib.rs"], ["fuzz"]), ["core", "hashes", "rpc", "spv", "wallet"])

    def test_markdown_affects_nothing(self):
        self.assertEqual(affected(METADATA, ["dash/README.md", "AGENTS.md"], []), [])

    def test_a_file_outside_every_crate_affects_every_tested_crate(self):
        self.assertEqual(affected(METADATA, ["rpc-client/src/lib.rs", ".cargo/config.toml"], ["fuzz"]),
                         ["core", "hashes", "rpc", "spv", "wallet"])

    def test_a_file_no_test_reads_affects_nothing(self):
        for file in [".manki.yml", ".codecov.yml", ".github/workflows/manki.yml", ".github/scripts/draft_ci.py", "deny.toml",
                     "contrib/run_clippy.py", "contrib/logo/logo.svg"]:
            self.assertEqual(affected(METADATA, [file], []), [], file)

    def test_a_file_the_tests_run_through_affects_every_tested_crate(self):
        for file in ["Cargo.toml", "Justfile", "mod.just", "rust-toolchain.toml", "contrib/setup-dashd.py", "contrib/new.py",
                     ".github/workflows/rust.yml", ".github/workflows/build-and-test.yml", ".github/mod.just",
                     ".github/actions/setup-self-hosted/action.yml"]:
            self.assertEqual(affected(METADATA, [file], ["fuzz"]), ["core", "hashes", "rpc", "spv", "wallet"], file)

    def test_untested_crates_are_left_out(self):
        self.assertEqual(affected(METADATA, ["dash/src/lib.rs"], ["fuzz", "rpc"]), ["core", "spv", "wallet"])

    def test_a_dependency_from_a_registry_is_not_a_workspace_edge(self):
        metadata = {"workspace_root": "/repo", "packages": [
            package("core", "dash"),
            {"name": "bench", "manifest_path": "/repo/bench/Cargo.toml", "dependencies": [{"name": "core"}]},
        ]}
        self.assertEqual(affected(metadata, ["dash/src/lib.rs"], []), ["core"])


class PlatformSpecificTest(unittest.TestCase):
    def found(self, file, text=""):
        return platform_specific([file], lambda _: text) == [file]

    def test_code_that_names_a_platform_is_found(self):
        for text in ['#[cfg(target_arch = "aarch64")]', "#[cfg(unix)]", "#[cfg(not(windows))]", "if cfg!(windows) {",
                     '#[cfg_attr(windows, ignore = "slow")]', "#[cfg_attr(\n    windows,\n    ignore\n)]",
                     '#[cfg(any(test, target_os = "macos"))]', "use std::os::fd::AsFd;", "use std::{fs::File, os::windows::io::AsHandle};",
                     '#[cfg(target_vendor = "apple")]', '#[cfg(target_has_atomic_load_store = "64")]',
                     "#[cfg(target_thread_local)]", "use std::{os::{unix::fs::PermissionsExt}};",
                     "#[cfg (unix)]", "if cfg! (windows) {"]:
            self.assertTrue(self.found("dash/src/lib.rs", text), text)
        for text in ["[target.'cfg(windows)'.dependencies]", "[features]\n\n[target.x86_64-pc-windows-msvc.dependencies]",
                     "[ target . x86_64-pc-windows-msvc . dependencies ]"]:
            self.assertTrue(self.found("hashes/Cargo.toml", text), text)

    def test_portable_code_is_not_found(self):
        for text in ["#[cfg(test)]", '#[cfg(feature = "std")]', "// Works on unix and windows",
                     "#[cfg(test)]\nfn f(x: &[u8]) { x.windows(2); }"]:
            self.assertFalse(self.found("dash/src/lib.rs", text), text)

    def test_only_rust_and_toml_text_is_read(self):
        self.assertFalse(self.found("dash/README.md", "#[cfg(unix)]"))

    def test_a_file_each_os_runs_differently_is_found(self):
        self.assertTrue(self.found("contrib/setup-dashd.py"))
        self.assertTrue(self.found("contrib/run_clippy.py"))
        self.assertTrue(self.found("dash-spv/src/logging.rs"))
        self.assertTrue(self.found("dash-spv/src/storage/io.rs"))
        self.assertTrue(self.found("dash-spv/src/storage/migrator/v2.rs"))
        self.assertTrue(self.found("Justfile"))
        self.assertTrue(self.found(".github/workflows/rust.yml"))
        self.assertTrue(self.found(".github/workflows/build-and-test.yml"))

    def test_the_command_reads_added_and_deleted_files_and_fails_on_an_unreadable_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com",
                                       "-c", "commit.gpgsign=false", *args],
                                      cwd=root, check=True, capture_output=True, text=True).stdout.strip()

            def platforms():
                return subprocess.run([sys.executable, affected_crates.__file__, "platforms", "HEAD^"],
                                      cwd=root, capture_output=True, text=True)

            git("init")
            (root / "deleted.rs").write_text("#[cfg(unix)]\n")
            git("add", "deleted.rs")
            git("commit", "-m", "base")
            (root / "deleted.rs").unlink()
            (root / "added.rs").write_text("#[cfg(windows)]\n")
            (root / "portable.rs").write_text("#[cfg(test)]\n")
            (root / ":colon.rs").write_text("#[cfg(windows)]\n")
            git("--literal-pathspecs", "add", "deleted.rs", "added.rs", "portable.rs", ":colon.rs")
            git("commit", "-m", "change")

            result = platforms()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split(), [":colon.rs", "added.rs", "deleted.rs"])

            blob = git("rev-parse", "HEAD:added.rs")
            (root / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
            self.assertNotEqual(platforms().returncode, 0)


if __name__ == "__main__":
    unittest.main()
