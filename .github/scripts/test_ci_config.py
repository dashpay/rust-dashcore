import unittest

from ci_config import check_commands, group_crates, test_commands

GROUPS = {"core": ["dashcore", "dash-network"], "wallet": ["key-wallet", "key-wallet-manager"], "empty": None}


class TestCommandsTest(unittest.TestCase):
    def test_group_crates(self):
        self.assertEqual(group_crates(GROUPS, ["wallet", "empty", "core"]),
                         ["key-wallet", "key-wallet-manager", "dashcore", "dash-network"])

    def test_empty_selection_runs_nothing(self):
        for coverage in (False, True):
            self.assertEqual(test_commands(group_crates(GROUPS, ["empty"]), coverage), [])

    def test_one_run_for_all_crates(self):
        self.assertEqual([cmd for _, cmd in test_commands(["dashcore", "dash-network"], coverage=False)], [
            ["cargo", "test", "-p", "dashcore", "-p", "dash-network", "--all-features", "--no-fail-fast"],
        ])

    def test_key_wallet_manager_also_runs_with_default_features(self):
        self.assertEqual([cmd for _, cmd in test_commands(["key-wallet", "key-wallet-manager"], coverage=False)], [
            ["cargo", "test", "-p", "key-wallet", "-p", "key-wallet-manager", "--all-features", "--no-fail-fast"],
            ["cargo", "test", "-p", "key-wallet-manager", "--no-fail-fast"],
        ])

    def test_coverage_runs_once_with_all_features(self):
        self.assertEqual([cmd for _, cmd in test_commands(["dashcore", "key-wallet-manager"], coverage=True)], [
            ["cargo", "llvm-cov", "--no-report", "-p", "dashcore", "-p", "key-wallet-manager", "--all-features",
             "--no-fail-fast"],
        ])

    def test_check_commands_cover_library_alone_and_all_targets(self):
        self.assertEqual(check_commands("key-wallet"), [
            ["cargo", "check", "-p", "key-wallet", "--all-features"],
            ["cargo", "check", "-p", "key-wallet", "--all-features", "--all-targets"],
        ])


if __name__ == "__main__":
    unittest.main()
