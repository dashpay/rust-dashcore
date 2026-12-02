import unittest

from ci_config import check_commands, test_commands


class TestCommandsTest(unittest.TestCase):
    def test_empty_selection_runs_nothing(self):
        for coverage in (False, True):
            self.assertEqual(test_commands([], coverage), [])

    def test_one_run_per_crate(self):
        self.assertEqual([cmd for _, cmd in test_commands(["dashcore", "dash-network"], coverage=False)], [
            ["cargo", "test", "-p", "dashcore", "--all-features", "--no-fail-fast"],
            ["cargo", "test", "-p", "dash-network", "--all-features", "--no-fail-fast"],
        ])

    def test_key_wallet_manager_also_runs_with_default_features(self):
        self.assertEqual([cmd for _, cmd in test_commands(["key-wallet", "key-wallet-manager"], coverage=False)], [
            ["cargo", "test", "-p", "key-wallet", "--all-features", "--no-fail-fast"],
            ["cargo", "test", "-p", "key-wallet-manager", "--all-features", "--no-fail-fast"],
            ["cargo", "test", "-p", "key-wallet-manager", "--no-fail-fast"],
        ])

    def test_coverage_runs_each_crate_once_with_all_features(self):
        self.assertEqual([cmd for _, cmd in test_commands(["dashcore", "key-wallet-manager"], coverage=True)], [
            ["cargo", "llvm-cov", "--no-report", "-p", "dashcore", "--all-features", "--no-fail-fast"],
            ["cargo", "llvm-cov", "--no-report", "-p", "key-wallet-manager", "--all-features", "--no-fail-fast"],
        ])

    def test_check_commands_cover_library_alone_and_all_targets(self):
        self.assertEqual(check_commands("key-wallet"), [
            ["cargo", "check", "-p", "key-wallet", "--all-features"],
            ["cargo", "check", "-p", "key-wallet", "--all-features", "--all-targets"],
        ])


if __name__ == "__main__":
    unittest.main()
