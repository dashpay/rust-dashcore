"""rpc_shadow.py on made-up nodes: rdashd/tests/rpc_shadow.rs runs this, and then the tool on real ones."""

import contextlib
import io
import json
import socket
import stat
import tempfile
import threading
import types
import unittest
import unittest.mock
from pathlib import Path

import rpc_shadow
from rpc_shadow import Different, Number, Shadow, Unusable


def block(chain, height):
    return f"{height:04x}{ord(chain):02x}".ljust(64, "0")


class Fake(rpc_shadow.Node):
    """A node whose chain is a list of letters, one for each block's branch. `says` gives its other replies, as JSON or as a
    function of the parameters; `then` runs after each call."""

    def __init__(self, name, chain, says=None, then=None):
        super().__init__(name, 0, "", 1)
        self.chain, self.says, self.then, self.asked = list(chain), says or {}, then, 0

    def raw(self, method, params):
        self.asked += 1
        assert self.asked < 5000, "the tool goes on without a result"
        result, error = "null", "null"
        hashes = [block(c, h) for h, c in enumerate(self.chain)]
        if method in self.says:
            result = self.says[method](self, *params) if callable(self.says[method]) else self.says[method]
        elif method == "getblockcount":
            result = str(len(hashes) - 1)
        elif method == "getbestblockhash":
            result = json.dumps(hashes[-1])
        elif method == "getblockhash":
            if params[0] < len(hashes):
                result = json.dumps(hashes[params[0]])
            else:
                error = '{"code":-8,"message":"Block height out of range"}'
        elif method == "getblockheader" and params[1:] != [False]:
            height = hashes.index(params[0]) if params[0] in hashes else -1
            depth = len(hashes) - height if height >= 0 else -1
            result = json.dumps({"height": height, "confirmations": depth}, separators=(",", ":"))
        elif method == "getchaintips":
            result = json.dumps([{"height": len(hashes) - 1, "hash": hashes[-1], "status": "active"}], separators=(",", ":"))
        if isinstance(result, tuple):
            result, error = "null" if len(result) == 1 else result[1], result[0]
        reply = f'[{{"result":{result},"error":{error},"id":0}}]'.encode()
        if self.then:
            self.then(self, method, params)
        return reply


class Clock:
    """Time that passes only while the tool waits, so that a loaded machine changes nothing."""

    def __init__(self):
        self.now, self.lock = 0.0, threading.Lock()

    def monotonic(self):
        return self.now

    def pause(self, seconds):
        with self.lock:
            self.now += seconds


def options(**given):
    defaults = {"first": 0, "last": None, "step": 1, "patience": 100, "poll": 5, "callers": 1, "coins": False}
    return types.SimpleNamespace(**defaults | given)


class Tests(unittest.TestCase):
    def setUp(self):
        clock = Clock()
        for name, value in (("time", clock), ("pause", clock.pause)):
            patch = unittest.mock.patch.object(rpc_shadow, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def shadow(self, dashd, rdashd, **given):
        return Shadow([dashd, rdashd], options(**given))

    def run_quietly(self, shadow):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            try:
                shadow.run()
            finally:
                self.said = said.getvalue()
        return shadow.summary()

    def difference(self, dashd, rdashd, **given):
        with self.assertRaises(Different) as caught:
            self.run_quietly(self.shadow(dashd, rdashd, **given))
        return caught.exception.args

    def pair(self, chain, method, theirs, ours):
        return Fake("dashd", chain, {method: theirs}), Fake("rdashd", chain, {method: ours})

    def test_alike(self):
        for callers in (1, 4):
            summary = self.run_quietly(self.shadow(Fake("dashd", "aaaa"), Fake("rdashd", "aaaa"), last=3, callers=callers))
            self.assertEqual((summary["heights compared"], summary["tips compared"]), (4, 1))
            self.assertEqual(summary["tip's fields not compared"], {})

    def test_a_lasting_field(self):
        for callers in (1, 4):
            nodes = self.pair("aaa", "getblockstats", '{"height":1,"txs":1}', '{"height":1,"txs":2}')
            height, _, call, field, *values = self.difference(*nodes, callers=callers)
            self.assertEqual((height, call[0], field, values), (0, "getblockstats", "txs", ["1", "2"]))

    def test_a_difference_that_ends(self):
        asked = []
        ours = Fake("rdashd", "aa", {"getblockstats": lambda *_: "1" if asked.append(1) or len(asked) > 2 else "2"})
        summary = self.run_quietly(self.shadow(Fake("dashd", "aa", {"getblockstats": "1"}), ours, last=1))
        self.assertEqual(summary["heights compared"], 2)

    def test_the_tips_fields_are_compared_once_both_are_there(self):
        """rdashd is a block behind while block 1 is compared, and has wrong confirmations for it."""

        def header(node, block_hash, *form):
            height = int(block_hash[:4], 16)
            return (
                f'{{"height":{height},"confirmations":{len(node.chain) - height + 5 * (node.name == "rdashd" and height == 1)}}}'
            )

        def catch_up(node, method, _):
            node.calls = getattr(node, "calls", 0) + 1
            if node.calls == 80:
                node.chain.append("a")

        dashd, rdashd = (
            Fake("dashd", "aaaa", {"getblockheader": header}),
            Fake("rdashd", "aaa", {"getblockheader": header}, catch_up),
        )
        height, _, call, field, *_ = self.difference(dashd, rdashd)
        self.assertEqual((height, call[0], field), (1, "getblockheader", "confirmations"))

    def test_a_tip_isnt_done_before_its_calls_are(self):
        moved = []

        def move_away_and_back(node, method, _):
            if method == "getdifficulty" and not moved:
                moved.append(node.chain.append("a"))
            elif method == "getblockcount" and moved == [None]:
                moved.append(node.chain.pop())

        dashd, rdashd = self.pair("aaa", "getdifficulty", "1", "2")
        rdashd.then = move_away_and_back
        height, _, call, *_ = self.difference(dashd, rdashd)
        self.assertEqual((height, call[0]), (2, "getdifficulty"))

    def test_chains_that_stay_apart(self):
        for step in (1, 100):
            dashd, rdashd = Fake("dashd", "aaaab"), Fake("rdashd", "aaaac")
            height, _, call, *values = self.difference(dashd, rdashd, step=step)
            self.assertEqual((height, call[0]), (4, "getblockhash"))
            self.assertNotEqual(*values[1:])

    def test_a_reorg_on_one_node_first(self):
        dashd, rdashd = Fake("dashd", "aaaa"), Fake("rdashd", "aaaa")
        turns = []

        def reorganise(node, method, _):
            if method == "masternodelist" and dashd.chain[-1] == "a":
                dashd.chain[2:] = "bbb"
            if dashd.chain[-1] == "b" and method == "getblockcount":
                turns.append(1)
                if len(turns) == 3:
                    node.chain[2:] = "bbb"

        rdashd.then = reorganise
        summary = self.run_quietly(self.shadow(dashd, rdashd, last=4))
        self.assertEqual((summary["heights compared"], summary["reorgs"], summary["last height"]), (5, 1, 4))

    def test_side_branches(self):
        def tips(*others):
            tip = {"height": 1, "hash": block("a", 1), "status": "active"}
            return json.dumps([tip, *({"height": 1, "hash": block(c, 1), "status": s} for c, s in others)], separators=(",", ":"))

        same = [
            (tips(("b", "valid-fork"), ("c", "valid-fork")), tips(("c", "valid-fork"), ("b", "valid-fork"))),
            (tips(("b", "valid-fork")), tips(("b", "headers-only"))),
            (tips(("b", "valid-fork")), tips()),
        ]
        for theirs, ours in same:
            summary = self.run_quietly(self.shadow(*self.pair("aa", "getchaintips", theirs, ours), last=1))
            self.assertEqual(summary["tips compared"], 1)
        nodes = self.pair("aa", "getchaintips", tips(("b", "valid-fork")), tips(("b", "invalid")))
        self.assertEqual(self.difference(*nodes)[3], "[1].status")

    def test_a_nodes_own_values_need_their_type(self):
        ours = '{"chain":"main","size_on_disk":%s}'
        nodes = lambda value: self.pair("aa", "getblockchaininfo", ours % "5", value)  # noqa: E731
        self.assertEqual(self.run_quietly(self.shadow(*nodes(ours % "6"), last=1))["tips compared"], 1)
        for value in (ours % '"6"', '{"chain":"main"}'):
            self.assertEqual(self.difference(*nodes(value))[3], "size_on_disk")

    def test_the_warning_of_a_pre_release(self):
        said = '{"chain":"main","warnings":"%s"}'
        pre_release = said % rpc_shadow.PRE_RELEASE
        summary = self.run_quietly(self.shadow(*self.pair("aa", "getblockchaininfo", pre_release, said % ""), last=1))
        self.assertEqual(summary["tips compared"], 1)
        self.assertEqual(summary["ignored"], {"getblockchaininfo: dashd's warning that it is a pre-release": 1})
        for theirs, ours in ((pre_release, said % "other"), (said % "other", said % ""), (said % "", pre_release)):
            self.assertEqual(self.difference(*self.pair("aa", "getblockchaininfo", theirs, ours))[3], "warnings")

    def test_a_call_that_never_worked(self):
        error = '{"code":-1,"message":"no index"}'
        never, once = lambda *_: (error,), lambda _, block_hash: "1" if block_hash == block("a", 1) else (error,)
        for reply, named in ((never, ["getblockfilter"]), (once, [])):
            shadow = self.shadow(*self.pair("aaa", "getblockfilter", reply, reply), last=2)
            self.assertIn("getblockfilter", self.run_quietly(shadow)["same error from both"])
            self.assertEqual(shadow.without_answer(), named)

    def test_a_field_given_twice_or_spelled_otherwise(self):
        nodes = self.pair("aaa", "protx", '{"a":1,"metaInfo":{}}', '{"a":1,"a":2,"metaInfo":{}}')
        self.assertEqual(self.difference(*nodes)[3], "(a field given twice)")
        self.assertEqual(self.difference(*self.pair("aa", "getblockstats", "[1]", "[1 ]"))[3], "(spacing or escapes)")
        self.assertEqual(self.difference(*self.pair("aa", "getblockstats", "1.0", "1"))[4:], ("1.0", "1"))

    def test_a_refused_block(self):
        """A node behind is waited for. That it refuses the other's block must last too."""
        invalid = json.dumps([{"height": 2, "hash": block("a", 2), "status": "invalid"}], separators=(",", ":"))
        height, _, call, field, *values = self.difference(Fake("dashd", "aaa"), Fake("rdashd", "aa", {"getchaintips": invalid}))
        self.assertEqual((height, call[0], field, values), (2, "getchaintips", "status", ["active", "invalid"]))
        asked = []

        def catch_up(node, method, _):
            asked.append(method)
            if asked.count("getblockcount") == 40:
                node.chain.append("a")

        self.assertEqual(
            self.run_quietly(self.shadow(Fake("dashd", "aaa"), Fake("rdashd", "aa", then=catch_up), last=2))["last height"], 2
        )
        self.assertIn("rdashd has stayed at height 1, the other is at 2", self.said)

    def test_an_error_ends_the_run_without_its_text(self):
        for reply in (('{"code":-1,"message":"secret"}',), ('{"code":-1,"message":"secret"}', '"00"'), "null"):
            bad = Fake("rdashd", "aa", {"getblockhash": lambda *_, reply=reply: reply})
            with self.assertRaises(Unusable) as caught:
                self.run_quietly(self.shadow(Fake("dashd", "aa"), bad))
            self.assertNotIn("secret", str(caught.exception))

    def test_a_node_that_accepts_and_never_answers(self):
        with tempfile.NamedTemporaryFile() as cookie, socket.create_server(("127.0.0.1", 0)) as server:
            node = rpc_shadow.Node("rdashd", server.getsockname()[1], cookie.name, 1)
            self.assertEqual(node.timeout, 60)
            self.assertEqual(rpc_shadow.Node("rdashd", 0, "", 300).timeout, 300)
            node.timeout = 0.1
            with self.assertRaisesRegex(Unusable, "rdashd: no answer to getblockcount in 0.1 s"):
                node("getblockcount")
            server.settimeout(0.1)
            server.accept()[0].close()
            with self.assertRaises(TimeoutError):  # it asked only once
                server.accept()

    def test_the_report(self):
        difference = Different(7, "b" * 64, ("getblock", ["b" * 64, 3]), "tx[0].x", Number("10.0"), "10.0")
        for public in (False, True):
            with tempfile.TemporaryDirectory() as home, contextlib.redirect_stdout(io.StringIO()) as said:
                rpc_shadow.report(difference, public, Path(home))
                path = Path(home) / "differences.jsonl"
                self.assertIn('"dashd": 10.0, "rdashd": "10.0"', path.read_text())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertIn("DIFFERENCE at height 7: getblock BLOCK 3: tx[0].x\n", said.getvalue())
                self.assertEqual("10.0" in said.getvalue(), not public)


if __name__ == "__main__":
    unittest.main()
