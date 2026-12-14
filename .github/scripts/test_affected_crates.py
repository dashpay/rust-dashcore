import unittest

from affected_crates import affected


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

    def test_untested_crates_are_left_out(self):
        self.assertEqual(affected(METADATA, ["dash/src/lib.rs"], ["fuzz", "rpc"]), ["core", "spv", "wallet"])

    def test_a_dependency_from_a_registry_is_not_a_workspace_edge(self):
        metadata = {"workspace_root": "/repo", "packages": [
            package("core", "dash"),
            {"name": "bench", "manifest_path": "/repo/bench/Cargo.toml", "dependencies": [{"name": "core"}]},
        ]}
        self.assertEqual(affected(metadata, ["dash/src/lib.rs"], []), ["core"])


if __name__ == "__main__":
    unittest.main()
