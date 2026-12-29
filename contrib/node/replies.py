"""What may differ between dashd's and rdashd's replies to the same calls, for chain_values.py and
conformance/scripts/rpc_shadow.py. A reply is that to a batch, as bytes."""

import json
import re


class Number(str):
    """A number as the reply spells it; its repr differs from that of the same text in quotes."""

    __slots__ = ()

    def __repr__(self):
        return f"Number({str(self)})"


def strict(reply):
    """The parsed reply, with numbers as they are written and no key given twice. Compare it by its repr: True == 1."""

    def unique(pairs):
        assert len(dict(pairs)) == len(pairs), pairs
        return dict(pairs)

    return json.loads(reply, parse_float=Number, parse_int=Number, object_pairs_hook=unique)


def plain(value, key=None):
    """`value` without the values in metaInfo, a node's own record of its connections to a masternode; updatedMNs in one order."""
    if isinstance(value, dict):
        return {k: dict.fromkeys(v) if k == "metaInfo" and isinstance(v, dict) else plain(v, k) for k, v in value.items()}
    if isinstance(value, list):
        items = [plain(v) for v in value]
        return sorted(items, key=repr) if key == "updatedMNs" else items
    return value


def by_txid(reply):
    """A reply to getrawmempool with the transactions in order: dashd lists them by a hash table with a random salt."""
    [reply] = strict(reply)
    result = reply["result"]
    if isinstance(result, list):
        result = sorted(result)
    elif isinstance(result, dict):
        result = result | {"txids": sorted(result["txids"])} if "txids" in result else dict(sorted(result.items()))
    return reply | {"result": result}


# A node counts the InstantSend locks it received itself, estimates the size of its own database, and has the stale
# blocks it saw in its block files.
OWN_NUMBER = {
    "getblockchaininfo": b"size_on_disk",
    "getmempoolinfo": b"instantsendlocks",
    "gettxoutsetinfo": b"disk_size",
}


def without_own_number(method, reply):
    return re.sub(rb'"%s":\d+' % OWN_NUMBER[method], b"", reply)


def own_numbers(method, reply):
    return ", ".join(x.decode() for x in re.findall(rb'"%s":(\d+)' % OWN_NUMBER[method], reply))


def shared_tips(theirs, ours):
    """The getchaintips replies as they are, less the side branches that only one node knows, and these branches' names."""
    tips = [[tip for reply in strict(replies) for tip in reply["result"]] for replies in (theirs, ours)]
    shared = {tip["hash"] for tip in tips[0]} & {tip["hash"] for tip in tips[1]}
    own = [[tip for tip in known if tip["status"] != "active" and tip["hash"] not in shared] for known in tips]
    gone = {b'"hash":"%s"' % tip["hash"].encode() for tip in own[0] + own[1]}

    def kept(tip):
        return b"" if any(name in tip[0] for name in gone) else tip[0].rstrip(b",") + b","

    names = [
        f"getchaintips, only {node} knows: {tip['status']} at {tip['height']}, {tip['hash']}"
        for node, known in zip(("dashd", "rdashd"), own)
        for tip in known
    ]
    return *(re.sub(rb"\{[^{}]*\},?", kept, replies) for replies in (theirs, ours)), names


def named(call):
    method, params = call
    return " ".join([method] + [str(p) for p in params[:1] if method in ("protx", "quorum")])


def replies_to(calls, text):
    """The parsed batch, or None if it isn't valid JSON with exactly one reply to each call, in their order."""

    def refuse(constant):
        raise ValueError(constant)

    try:
        replies = json.loads(text, parse_constant=refuse)
    except ValueError:
        return None
    if type(replies) is not list or len(replies) != len(calls):
        return None
    good = all(type(r) is dict and r.keys() == {"result", "error", "id"} and repr(r["id"]) == str(i) for i, r in enumerate(replies))
    return replies if good else None


def differences(calls, theirs, ours, parsed):
    """The calls whose replies differ, and what was ignored."""
    method = calls[0][0]
    if None in parsed:
        return [("not a reply to every call", [method], *(x[-300:].decode(errors="replace") for x in (theirs, ours)))], []
    if theirs == ours:
        return [], []
    ignored = []
    if all(reply["error"] is None for replies in parsed for reply in replies):
        same, ignored = same_but_own(calls[0], theirs, ours, parsed)
        if same:
            return [], ignored
    a, b = (json.loads(x, object_pairs_hook=lambda p: p, parse_float=str) for x in (theirs, ours))
    different = [(m, p, *around(json.dumps(x), json.dumps(y))) for (m, p), x, y in zip(calls, a, b) if x != y]
    return different or [("batch", [method], "same values", "other bytes")], ignored


def same_but_own(call, theirs, ours, parsed):
    """Whether successful replies differ only in what is a node's own, and the names of that. Of replies that differ otherwise
    too, only the numbers and the side branches are named: those differences are reported whole."""
    method = call[0]
    if method in OWN_NUMBER:
        name = OWN_NUMBER[method].decode()
        for text, replies in zip((theirs, ours), parsed):  # the number must be there, and nowhere else in the reply
            if text.count(OWN_NUMBER[method]) != len(replies) or any(type(r["result"].get(name)) is not int for r in replies):
                return False, []
        names = [f"{method}, {name}: dashd {own_numbers(method, theirs)}, rdashd {own_numbers(method, ours)}"]
        return without_own_number(method, theirs) == without_own_number(method, ours), names
    if method == "getchaintips":
        a, b, names = shared_tips(theirs, ours)
        return a == b, names
    if method == "getrawmempool":
        same = repr(by_txid(theirs)) == repr(by_txid(ours))
        return same, ["getrawmempool, order"] if same else []
    if b"updatedMNs" in theirs or b"metaInfo" in theirs:
        same = repr(plain(strict(theirs))) == repr(plain(strict(ours)))
        return same, [f"{named(call)}, metaInfo's values or the order of updatedMNs"] if same else []
    return False, []


def around(a, b):
    """Both texts near their first difference."""
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a[max(0, i - 300) : i + 500], b[max(0, i - 300) : i + 500]
