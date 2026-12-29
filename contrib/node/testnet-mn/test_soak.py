"""soak.py's verdict and alarms on a made-up month."""
import contextlib, io, json, tempfile, time, unittest
from pathlib import Path

import soak

DAY = 86400
FLEET = {n: {"pro_tx_hash": n * 32, "drill": n == "m5", "evonode": n == "ev"} for n in ("m1", "m2", "m3", "m4", "m5", "ev")}
GOOD = [f"2027-02-01T00:00:00Z with {to} since height {since}: DKGs {{'llmq_50_60': 3}}, 0 not valid or not signed, PoSe score 0, ban height -1, 1 payments seen: good"
        for to, since in (("rdashd", 9), ("dashd", 300))]


def month(days=30, step=3600):
    """Samples every hour and four DKGs a day, with nothing wrong."""
    samples, dkgs = [], []
    for i in range(days * DAY // step + 1):
        nodes = {n: {"program": "rdashd", "pro_tx_hash": n * 32, "state": "READY", "unit": "active", "restarts": 0, "since": "x", "height": i, "warnings": "", "same_chain": True,
                     "disk_free_gb": 90.0, "rss_mb": 1500, "log": {"clsig_used": i, "islock_used": i, "mixes": [f"{n}{k}" for k in range(i // 50)]}} for n in FLEET}
        nodes["m5"]["swaps"] = GOOD
        samples.append({"t": 1 + i * step, "tip": i, "scanned": i, "hosts": {"a": True, "b": True}, "nodes": nodes, "platform": {"ev": True},
                        "chain": {n: {"penalty": 0, "ban": -1, "paid": i // 20} for n in FLEET}})
    for i in range(days * 4):
        dkgs.append({"mined": i * 6, "time": 2 + i * DAY // 4, "type": "llmq_50_60", "height": i * 6, "index": 0,
                     "ours": {n: [True, True] for n in FLEET}, "others": [44, 43, 42]})
    return samples, dkgs


class Soak(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        soak.STATE, soak.S = Path(self.dir.name), {"host": []}
        self.samples, self.dkgs = month()

    def verdict(self, clients={"dashd": ["m13", "m24"], "rdashd": ["m13", "x"]}):
        for name, rows in ("samples.jsonl", self.samples), ("dkgs.jsonl", self.dkgs):
            (soak.STATE / name).write_text("".join(json.dumps(r) + "\n" for r in rows))
        soak.save("nodes.json", FLEET)
        soak.save("clock.json", [{"t": 0, "block": -1, "why": "", "fleet": {n: k for n, k in FLEET.items() if not k["drill"]}}])
        soak.save("mixers.json", clients)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = soak.judge()
        return code, [line for line in out.getvalue().splitlines() if line.startswith(("FAIL", "OPEN"))][:-1 if code else None]

    def fails(self, words, others=0):
        code, bad = self.verdict()
        self.assertEqual(code, 1)
        self.assertEqual(len(bad), 1 + others, bad)
        self.assertTrue(any(words in line for line in bad), bad)

    def test_a_good_month(self):
        self.assertEqual(self.verdict(), (0, []))

    def test_too_early(self):
        self.samples, self.dkgs = month(days=20)
        code, bad = self.verdict()
        self.assertEqual(code, 2)
        self.assertTrue(all(line.startswith("OPEN") for line in bad), bad)

    def test_a_penalty(self):
        self.samples[70]["chain"]["m2"]["penalty"] = 66
        self.fails("no PoSe penalty")

    def test_a_penalty_between_two_samples(self):
        self.dkgs[9]["scores"] = {"m5": 66}
        self.assertEqual(self.verdict(), (0, []))
        self.dkgs[9]["scores"] = {"m2": 66}
        self.fails("m2 66 at 54")

    def test_the_score_is_read_at_the_block_of_a_missed_dkg(self):
        member = lambda name, valid: {"proTxHash": name * 32, "valid": valid}
        tx = {"qcTx": {"commitment": {"llmqType": 1, "quorumHash": "q", "quorumPublicKey": "1", "quorumIndex": 0, "signers": "04"}}}
        answers = {"getblockhash": "h", "getblock": {"hash": "h", "height": 7, "time": 5, "tx": [{}, tx]},
                   "quorum": {"type": "llmq_50_60", "height": 6, "members": [member("m1", False), member("xx", True), member("m2", True)]}}
        asked = []
        self.addCleanup(setattr, soak, "core", soak.core)
        soak.core = lambda *words: asked.append(words) or answers.get(words[0], {"state": {"PoSePenalty": 66}})
        row, = soak.commitments(7, {k["pro_tx_hash"]: n for n, k in FLEET.items()})
        self.assertEqual((row["ours"], row["others"], row["scores"]), ({"m1": [False, False], "m2": [True, True]}, [1, 1, 0], {"m1": 66}))
        self.assertEqual([words for words in asked if words[0] == "protx"], [("protx", "info", "m1" * 32, "h")])
        known = {k["pro_tx_hash"]: n for n, k in FLEET.items()}
        listed = []
        soak.core = lambda *words: answers.get(words[0]) or (listed if words[1] == "list" else None)
        self.assertEqual(soak.commitments(7, known)[0]["scores"], {"m1": None})  # its registration is gone
        for listed in ["m1" * 32], None:
            self.assertRaises(RuntimeError, soak.commitments, 7, known)

    def test_the_clock_starts_at_a_block(self):
        self.dkgs[0] |= {"time": -9, "scores": {"m2": 66}}
        self.fails("m2 66 at 0")

    def test_a_missed_dkg_without_its_score(self):
        self.dkgs[9]["ours"]["m2"] = [False, False]
        code, bad = self.verdict()
        self.assertEqual((code, len(bad)), (2, 1), bad)
        self.assertIn("no score read of m2 at 54", bad[0])

    def test_a_ban(self):
        self.samples[70]["chain"]["ev"]["ban"] = 5
        self.fails("no PoSe penalty")

    def test_the_drill_costs_the_four_nothing(self):
        for s in self.samples[60:70]:
            s["nodes"]["m5"] = {"program": None, "drill": True, "evonode": False}
        self.dkgs[1]["ours"]["m5"] = [False, False]
        self.assertEqual(self.verdict(), (0, []))
        self.samples[70]["chain"]["m5"]["penalty"] = 66
        self.fails("m5 had PoSe score 0")

    def test_only_three_run(self):
        for s in self.samples[60:70]:
            s["nodes"]["m1"]["state"] = None
        self.fails("4 regular masternodes")

    def test_dashd_does_not_count(self):
        for s in self.samples[60:70]:
            s["nodes"]["m1"]["program"] = "dashd"
        self.fails("4 regular masternodes")

    def test_a_short_restart_is_no_failure(self):
        self.samples[60]["nodes"]["m1"]["state"] = None
        self.samples[200]["nodes"]["m1"]["state"] = None
        self.assertEqual(self.verdict(), (0, []))

    def test_nobody_watched(self):
        del self.samples[60:70]
        self.fails("not everything was watched after")

    def test_a_host_or_the_chain_is_not_seen(self):
        for hours in 1, 5:
            for change in lambda s: s["hosts"].update(b=False), lambda s: s.update(tip=None, chain={}), lambda s: s["chain"].pop("m1"):
                self.samples, self.dkgs = month()
                for s in self.samples[60:60 + hours]:
                    change(s)
                if hours == 1:
                    self.assertEqual(self.verdict(), (0, []))
                else:
                    self.fails("not everything was watched after")

    def test_a_masternode_is_gone_or_another_one(self):
        for change in lambda s: s["nodes"].pop("m1"), lambda s: s["nodes"]["m1"].update(pro_tx_hash="other"):
            self.samples, self.dkgs = month()
            for s in self.samples[60:70]:
                change(s)
            self.fails("4 regular masternodes")

    def test_dkgs_that_are_not_read_yet(self):
        for s in self.samples:
            s["scanned"] = min(s["scanned"], 600)
        code, bad = self.verdict()
        self.assertEqual(code, 2)
        self.assertTrue(all(line.startswith("OPEN") for line in bad), bad)

    def test_the_last_block_is_not_read_yet(self):
        self.samples[-1]["scanned"] -= 1
        code, bad = self.verdict()
        self.assertEqual(code, 2)
        self.assertTrue(all(line.startswith("OPEN") for line in bad), bad)
        self.samples.append(self.samples[-1] | {"t": self.samples[-1]["t"] + 1, "tip": self.samples[-1]["tip"] + 1, "scanned": self.samples[-1]["tip"]})
        self.assertEqual(self.verdict(), (0, []))
        self.samples[-1]["hosts"] = {"a": True, "b": False}  # not a full sample, but it read the block
        self.assertEqual(self.verdict(), (0, []))

    def test_results_written_twice_count_once(self):
        self.dkgs[3]["ours"]["m1"] = [False, False]
        self.dkgs[3]["others"] = [44, 0, 0]
        self.dkgs += self.dkgs[2:4]
        self.verdict()
        self.assertEqual(len(soak.results()), 120)

    def test_the_watch_ended_early(self):
        self.dkgs[9]["others"] = [44, 44, 44]
        self.samples = self.samples[:-2 * 24]
        self.assertEqual(self.verdict()[0], 2)

    def test_worse_than_dashd(self):
        for d in self.dkgs[:20]:
            d["ours"]["m3"] = [False, False]
            d["scores"] = {"m3": 0}
        self.fails("valid in DKGs at least")

    def test_never_valid_in_one_type(self):
        self.dkgs.append(self.dkgs[-1] | {"type": "llmq_60_75", "ours": {"m1": [False, False]}, "scores": {"m1": 0}, "others": [59, 0, 0]})
        self.fails("each completed a DKG")

    def test_shares_of_one_never_used(self):
        for s in self.samples:
            s["nodes"]["m4"]["log"]["islock_used"] = 0
        self.fails("ChainLock and InstantSend shares")

    def test_few_mixes_or_one_client(self):
        self.assertEqual(self.verdict(clients={"dashd": ["m13"], "rdashd": ["x"]})[0], 1)
        for s in self.samples:
            for node in s["nodes"].values():
                node["log"]["mixes"] = []
        self.fails("50 CoinJoin sessions")

    def test_never_paid(self):
        for s in self.samples:
            s["chain"]["m1"]["paid"] = 7
        self.fails("each one was paid")

    def test_platform(self):
        for i in range(0, len(self.samples), 13 * 24):
            self.samples[i]["platform"]["ev"] = False
        self.fails("served Platform for 14 days")

    def test_a_swap_that_was_not_good(self):
        self.samples[-1]["nodes"]["m5"]["swaps"] = [GOOD[0], GOOD[1].replace(": good", ": NOT GOOD")]
        self.fails("m5 to dashd", others=1)

    def test_a_swap_needs_three_rounds_and_no_miss(self):
        for d in self.dkgs:
            if 100 < d["height"]:
                del d["ours"]["m5"]
        code, bad = self.verdict()
        self.assertEqual((code, len(bad)), (2, 2), bad)
        self.assertIn("m5 to dashd", bad[0])
        self.dkgs[5]["ours"]["m5"] = [True, False]
        self.fails("m5 to rdashd", others=2)

    def alarms(self, change, before=lambda s: None, dkgs=()):
        first, second = self.samples[100], self.samples[101]
        before(first)
        change(second)
        return list(soak.troubles(second, first, {n: k for n, k in FLEET.items()}, dkgs))

    def test_alarms(self):
        self.assertEqual(self.alarms(lambda s: None), [])
        self.assertIn("m1 has a PoSe score", self.alarms(lambda s: s["chain"]["m1"].update(penalty=3)))
        self.assertIn("m2 is PoSe-banned since height 9", self.alarms(lambda s: s["chain"]["m2"].update(ban=9)))
        self.assertIn("m3 warns: Warning", self.alarms(lambda s: s["nodes"]["m3"].update(warnings="Warning")))
        self.assertTrue(any("m4 ended" in a for a in self.alarms(lambda s: s["nodes"]["m4"].update(restarts=1, since="y"))))


    def test_alarms_about_what_is_not_seen(self):
        gone = lambda s: s["nodes"].pop("m1")
        self.assertEqual(self.alarms(gone), [])
        self.samples, _ = month(days=5)
        self.assertEqual(self.alarms(gone, before=gone), ["m1 is in no fleet file any more"])
        self.samples, _ = month(days=5)
        lag = lambda s: s.update(scanned=s["tip"] - 30)
        self.assertEqual(len(self.alarms(lag, before=lag)), 1)

    def test_the_platform_record(self):
        path = soak.STATE / "hours.jsonl"
        self.assertFalse(soak.serves_platform(path))
        for look, age, serves in ([], 60, True), (["a port"], 60, False), ([], 8000, False):
            when = soak.datetime.datetime.fromtimestamp(soak.time.time() - age, soak.datetime.timezone.utc)
            path.write_text(json.dumps({"time": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "look": look}) + "\n")
            self.assertEqual(soak.serves_platform(path), serves)

    def test_dkgs_are_read_once(self):
        read = []
        self.addCleanup(setattr, soak, "commitments", soak.commitments)
        soak.commitments = lambda height, nodes: read.append(height) or [{"mined": height}]
        for last in 98, 98, 101, 101, 100, 102:
            soak.scan(last, FLEET)
        self.assertEqual(read, [99, 100, 101, 102])
        self.assertEqual([d["mined"] for d in soak.lines("dkgs.jsonl")], read)

    def test_a_name_that_another_registration_uses(self):
        asked = []
        self.addCleanup(setattr, soak, "commitments", soak.commitments)
        soak.commitments = lambda height, nodes: asked.append(nodes) or []
        soak.save("scanned.json", {"height": 6})
        soak.save("clock.json", [{"t": 0, "block": 5, "fleet": {"m2": FLEET["m2"]}}])
        soak.scan(7, FLEET | {"m2": FLEET["m2"] | {"pro_tx_hash": "new"}, "m6": FLEET["m2"]})
        self.assertEqual(asked, [{k["pro_tx_hash"]: n for n, k in FLEET.items()}])

    def test_the_clock_starts_at_a_locked_block(self):
        self.samples[100] |= {"t": int(time.time()), "tip": 100, "scanned": 99}
        (soak.STATE / "samples.jsonl").write_text(json.dumps(self.samples[100]) + "\n")
        soak.save("nodes.json", FLEET)
        soak.save("scanned.json", {"height": 99})
        with contextlib.redirect_stdout(io.StringIO()):
            soak.start(None)
            self.assertEqual(soak.load("clock.json", None)[-1]["block"], 99)
            (soak.STATE / "samples.jsonl").write_text(json.dumps(self.samples[100] | {"scanned": 53}) + "\n")
            self.assertRaises(SystemExit, soak.start, "again")

    def test_a_block_that_cannot_be_read_costs_no_sample(self):
        self.addCleanup(setattr, soak, "core", soak.core)
        answers = {"getblockcount": 9, "getbestchainlock": {"known_block": True, "height": 9}}
        soak.core = lambda *words: answers.get(words[0])
        soak.save("scanned.json", {"height": 6})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            soak.sample()
        self.assertIn("no block 7", out.getvalue())
        self.assertEqual([(s["tip"], s["scanned"]) for s in soak.lines("samples.jsonl")], [(9, 6)])

    def test_what_may_last_a_moment(self):
        off = lambda s: s["nodes"]["m1"].update(state=None)
        self.assertEqual(self.alarms(off), [])
        self.assertTrue(any("m1 isn't READY" in a for a in self.alarms(off, before=off)))

    def test_too_few_signatures(self):
        dkgs = [d | {"ours": {"m1": [True, i % 4 == 0]}} for i, d in enumerate(self.dkgs[:8])]
        self.assertTrue(any("signed only 2 of its last 8" in a for a in self.alarms(lambda s: None, dkgs=dkgs)))

    def test_an_alarm_comes_once(self):
        row = self.samples[101]
        row["chain"]["m1"]["penalty"] = 3
        (soak.STATE / "samples.jsonl").write_text(json.dumps(self.samples[100]) + "\n" + json.dumps(row) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            soak.alarms(row, FLEET)
            soak.alarms(row, FLEET)
        self.assertEqual([a["alarm"] for a in soak.lines("alarms.jsonl")], ["m1 has a PoSe score"])


if __name__ == "__main__":
    unittest.main()
