"""fleet.py: the units, the settings and the reading of debug.log."""
import tempfile, tomllib, unittest
from hashlib import sha256
from pathlib import Path

import fleet

HERE = Path(__file__).resolve().parent
SHIPPED = (HERE.parent / "release/rdashd.service").read_text()


class Fleet(unittest.TestCase):
    def setUp(self):
        self.fleet = tomllib.loads((HERE / "fleet.example.toml").read_text())
        self.nodes = {e["name"]: fleet.Masternode(self.fleet, e) for e in self.fleet["masternode"]}

    def test_the_units_exclude_each_other(self):
        for program, other in ("rdashd", "dashd"), ("dashd", "rdashd"):
            unit = fleet.template(SHIPPED, program)
            self.assertIn(f"Conflicts={other}@%i.service\nAfter={other}@%i.service\n", unit)
            self.assertIn(f"ExecStart=/usr/bin/{program} -pid=/run/{program}-%i/{program}.pid", unit)
            self.assertIn(f"-datadir=/var/lib/{program}-%i ", unit)
            self.assertIn(f"\nUser={program}\n", unit)
            self.assertIn("TimeoutStopSec=30min", unit)
            self.assertNotIn(f"/{other}", unit)

    def test_a_changed_release_unit_is_noticed(self):
        with self.assertRaises(SystemExit):
            fleet.template(SHIPPED.replace("-datadir=/var/lib/rdashd", "-datadir=/srv/rdashd"), "rdashd")

    def test_settings(self):
        node = self.nodes["mn5"]
        serve, sync = node.settings("serve", "masternodeblsprivkey=x"), node.settings("sync", None)
        self.assertTrue(serve.startswith("testnet=1\n"))
        self.assertIn("[test]\nport=20007\nexternalip=203.0.113.10\nrpcport=30007\n", serve)
        self.assertLess(serve.index("masternodeblsprivkey=x"), serve.index("[test]"))
        self.assertNotIn("masternodeblsprivkey", sync)
        self.assertIn("listen=0\nrpcport=30107\n", sync)
        self.assertEqual(node.programs(), ("rdashd", "dashd"))
        self.assertEqual(self.nodes["mn1"].programs(), ("rdashd",))

    def test_the_log_is_read_once_and_through_a_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            fleet.RECORD, log = Path(d), Path(d) / "debug.log"
            node = fleet.Masternode(self.fleet, {"name": "m", "cli": [], "log": str(log)})
            lock = sha256(sha256(b"\x05clsig" + (77).to_bytes(4, "little")).digest()).digest()[::-1].hex()
            made = lambda i, t: f"T CSigSharesManager::CreateSigShare -- created sigShare. signHash=aa, id={i}, msgHash=bb, llmqType={t}, quorum=cc, time=1\n"
            used = lambda i: f"T CSigSharesManager::TryRecoverSig -- recovered signature. id={i}, msgHash=bb, time=1\n"
            mix = "CCoinJoinServer::CommitFinalTransaction -- "
            totals = lambda: fleet.read_log(node, "rdashd", 80)
            log.write_text(made(lock, 1) + made("ab", 5) + made("cd", 4) + used("ef") + "half a li")
            self.assertEqual(totals(), {"clsig_made": 1, "clsig_used": 0, "islock_made": 1, "islock_used": 0, "mixes": []})
            with log.open("a") as f:
                f.write("ne\n" + used(lock) + used(lock) + f"{mix}finalTransaction={'1' * 64}\n")
            self.assertEqual(totals()["clsig_used"], 1)
            with log.open("a") as f:
                f.write(f"{mix}COMPLETED -- RESETTING\n" + used("cd"))
            log.rename(f"{log}.1")
            log.write_text(used("ab"))
            want = {"clsig_made": 1, "clsig_used": 1, "islock_made": 1, "islock_used": 1, "mixes": ["1" * 64]}
            self.assertEqual(totals(), want)
            self.assertEqual(totals(), want)


if __name__ == "__main__":
    unittest.main()
