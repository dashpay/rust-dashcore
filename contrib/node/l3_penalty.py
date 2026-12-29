"""The M5 claim's plane `peer-penalty`: a peer's score by the result class of what it sent, loaded by
l3_rejects.py.

A pair is an entry, which is a way from a message to a score, and the result class there or the
message of a `Misbehaving` call. Three files make the pairs, and none does alone:
  penalty-sites-<tag>.json  generated from Core: each class's scores in the two switches of
                            net_processing.cpp, and every call between a message and a score;
  peer-penalty-<tag>.toml   by hand: which calls an entry takes, and what is left out, with the
                            Core lines and what it needs;
  peer-penalties.json       node-l1's cases (node-l1/census), each naming its pair.
Every class at every entry is a pair unless it is left out, or nothing in Core gives it. Where the
switch's guard tells an inbound peer from an outbound one, each is a pair. So a class, a call or a
score that a later tag adds fails o10-check until the hand file has a place for it.

A claim counts a pair from a report of node-l1's `peer_penalties` example at the claimed head, where
Core and the node did the same to the peer and its score is the switch's, in each of the pair's
cases. The plane is covered once every pair is.
"""

import json
from pathlib import Path
import re
import tomllib

SCHEMA = "l3-peer-penalties/1"
PLANE = "peer-penalty"
SWITCHES = {"MaybePunishNodeForBlock": "BLOCK_", "MaybePunishNodeForTx": "TX_"}
SCORE_CALL = "Misbehaving"
PEERS = ("inbound", "outbound")
# The function a message comes in by; the scan gives the callers of every other one with a score.
ROOT = "ProcessMessage"
# The calls that say whether a block came as a compact one.
SAYS_VIA = ("MaybePunishNodeForBlock", "ProcessHeadersMessage", "mapBlockSource.emplace")
# What a call says of `via_compact_block`, by the text of its argument; None passes on another's.
VIA = {"true": True, "false": False, "via_compact_block": None, "!it->second.second": None,
       "std::make_pair(pfrom.GetId(), false)": True, "std::make_pair(pfrom.GetId(), true)": False}
# A switch arm's guard -> whether it holds for (via_compact_block, peer).
GUARDS = {
    "": lambda via, peer: True,
    "!via_compact_block": lambda via, peer: not via,
    "!via_compact_block && !node_state->m_is_inbound": lambda via, peer: not via and peer == "outbound",
}
LITERAL = re.compile(r'(?:strprintf\()?"([^"]*)"')
SCORED = re.compile(r"Misbehaving: peer=N \(0 -> (\d+)\)")


def fixture_names(tag):
    return {"sites": f"penalty-sites-{tag}.json", "hand": f"peer-penalty-{tag}.toml"}


def inputs(tag, fixture_dir, census_dir, dumps, sites=None):
    """The plane's inputs at `tag`, and their texts by file name; `sites` replaces the checked-in
    scan (o10-check's own)."""
    paths = {k: Path(fixture_dir) / name for k, name in fixture_names(tag).items()}
    paths["cases"] = Path(census_dir) / "peer-penalties.json"
    texts = {k: dumps(sites) if k == "sites" and sites is not None else path.read_text()
             for k, path in paths.items()}
    values = {k: tomllib.loads(t) if k == "hand" else json.loads(t) for k, t in texts.items()}
    return values, {paths[k].name: t for k, t in texts.items()}


def call_name(call):
    """`<function>#<n>: <message>`, the message a literal's text or the argument."""
    literal = LITERAL.match(call["args"][1])
    return f"{call['site']}: {literal.group(1) if literal else call['args'][1]}"


def pair_name(pair):
    return f"{pair['entry']}: {pair['what']}" + (f", {pair['peer']}" if "peer" in pair else "")


def pairs(values):
    """(the pairs, each {entry, what, score[, peer]}; those left out, each {entry, what, why}; why the
    hand file does not fit the scan)."""
    sites, hand = values["sites"], values["hand"]
    found, left, out = [], [], []
    calls = {f"{callee} {c['site']}": c for callee, cs in sites["calls"].items() if callee != SCORE_CALL for c in cs}
    taken, given_up = set(), {}
    entries = {e["name"]: e["calls"] for e in hand["entry"]}
    for e in hand["left_out"]:
        for entry in e["entries"]:
            for what in e["classes"]:
                if (entry, what) in given_up:
                    out.append(f"{entry}: {what}: left out twice")
                given_up[entry, what] = {"why": e["why"], **({"lock": True} if e.get("lock") else {})}
    used = set()
    for entry, names in entries.items():
        taken |= set(names)
        if missing := [n for n in names if n not in calls]:
            out.append(f"{entry}: {', '.join(missing)}: no such call at the tag")
            continue
        prefixes = {SWITCHES[n.split()[0]] for n in names if n.split()[0] in SWITCHES}
        if len(prefixes) != 1:
            out.append(f"{entry}: its calls reach {len(prefixes)} switches, not one")
            continue
        prefix = prefixes.pop()
        via = False
        if prefix == "BLOCK_":
            says = [calls[n]["args"][1 if n.startswith("MaybePunish") else -1] for n in names
                    if n.split()[0] in SAYS_VIA]
            if unknown := [a for a in says if a not in VIA]:
                out.append(f"{entry}: {', '.join(unknown)}: what it says of via_compact_block is not known")
                continue
            said = {VIA[a] for a in says} - {None}
            if len(said) != 1:
                out.append(f"{entry}: its calls do not settle via_compact_block")
                continue
            via = said.pop()
        for what, arm in sites["classes"].items():
            if not what.startswith(prefix):
                continue
            if unknown := [g for g, _ in arm["scores"] if g not in GUARDS]:
                out.append(f"{what}: scored if {', '.join(unknown)}: no such guard is known")
                continue
            key = next((k for k in ((entry, what), (entry, "*")) if k in given_up), None)
            if key:
                used.add(key)
            if arm.get("given") is False:
                why = f"nothing in Core gives it (consensus/validation.h:{arm['line']})"
                left.append({"entry": entry, "what": what, "why": why})
                continue
            if key:
                left.append({"entry": entry, "what": what, **given_up[key]})
                continue
            by_peer = {p: sum(n for guard, n in arm["scores"] if GUARDS[guard](via, p)) for p in PEERS}
            if len(set(by_peer.values())) == 1:
                found.append({"entry": entry, "what": what, "score": by_peer[PEERS[0]]})
            else:
                found += [{"entry": entry, "what": what, "peer": p, "score": n} for p, n in by_peer.items()]
    out += [f"{entry}: {what}: left out, and it is no class of the entry" for entry, what in given_up
            if (entry, what) not in used]
    scores = {call_name(c): c for c in sites["calls"][SCORE_CALL]}
    placed = {}
    for e in hand["score"]:
        placed.setdefault(e["call"], []).append(e)
        ways, function = e.get("calls", []), e["call"].split("#")[0]
        taken |= set(ways)
        if missing := [n for n in ways if n not in calls]:
            out.append(f"{e['call']}: {', '.join(missing)}: no such call at the tag")
        if function != ROOT and function not in sites["calls"]:
            out.append(f"{e['call']}: the scan does not give the calls of {function}")
        if (call := scores.get(e["call"])) and call["args"][0].isdigit():
            found += [{"entry": entry, "what": e["call"].split(": ", 1)[1], "score": int(call["args"][0])}
                      for entry in e["entries"]]
        elif call:
            out.append(f"{e['call']}: its score is {call['args'][0]}, not a number")
    out += [f"{name}: a call no entry takes" for name in calls if name not in taken]
    for e in hand["out_of_scope"]:
        for name in e["calls"]:
            placed.setdefault(name, []).append(e)
    out += [f"{name}: placed {len(p)} times" for name, p in placed.items() if len(p) > 1]
    out += [f"{name}: no such score at the tag" for name in placed if name not in scores]
    out += [f"{name}: a score with no place" for name in scores if name not in placed]
    out += [f"{name}: its text is not the one read by hand (now {sha})" for name, sha in sites["read"].items()
            if hand.get("read", {}).get(name) != sha]
    out += [f"{use}: a use of mapBlockSource with no place" for use in sites["touches"] if use not in hand.get("touches", [])]
    out += [f"{use}: no such use of mapBlockSource" for use in hand.get("touches", []) if use not in sites["touches"]]
    return found, left, out


def cases_of(values):
    """Each pair's cases, by the pair's name; and why the listed cases do not fit the pairs."""
    found, left, _ = pairs(values)
    by_name = {pair_name(p): p for p in found}
    cases, out = {}, []
    for c in values["cases"]["cases"]:
        name = next((n for n in (f"{c['entry']}: {c['what']}", f"{c['entry']}: {c['what']}, {c['peer']}")
                     if n in by_name), None)
        if name is None:
            why = next((l["why"] for l in left if (l["entry"], l["what"]) == (c["entry"], c["what"])), None)
            out.append(f"{c['case']}: " + (f"a case of a pair left out ({why})" if why else "a case of no pair"))
        elif c["score"] != by_name[name]["score"]:
            out.append(f"{c['case']}: scores {c['score']}, Core's switch {by_name[name]['score']}")
        else:
            cases.setdefault(name, []).append(c["case"])
    return cases, out


def problems(values):
    """Why the inputs do not stand."""
    return pairs(values)[2] + cases_of(values)[1]


def notes(values):
    """(what is left out, why) for each row of the hand file."""
    return [(f"{'/'.join(e['entries'])}: {'/'.join(e['classes'])}", e["why"]) for e in values["hand"]["left_out"]]


def bind(row, values):
    """The plane's row with its pairs, each with its cases, what is left out, and the scores out of
    its scope."""
    found, left, _ = pairs(values)
    cases = cases_of(values)[0]
    bound = []
    for pair in found:
        name = pair_name(pair)
        what = {"cases": sorted(cases[name])} if name in cases else {"open": "no case"}
        bound.append({"pair": name, "score": pair["score"], **what})
    done = sum("cases" in p for p in bound)
    status = "bound" if bound and done == len(bound) else "partial" if done else "unfilled"
    by_why = {}
    for l in left:
        classes, entries = by_why.setdefault((l["why"], l.get("lock", False)), ([], []))
        classes += [l["what"]] if l["what"] not in classes else []
        entries += [l["entry"]] if l["entry"] not in entries else []
    left_out = [{"classes": classes, "entries": entries, "why": why, **({"lock": True} if lock else {})}
                for (why, lock), (classes, entries) in by_why.items()]
    return {**row, "status": status, "pairs": bound, "left_out": left_out,
            "out_of_scope": values["hand"]["out_of_scope"]}


def left_out_line(l):
    return f"left out: {', '.join(l['classes'])} at {', '.join(l['entries'])} ({l['why']})"


def out_of_scope_line(e):
    return f"out of scope: {', '.join(e['calls'])} ({e['why']})"


def needing_a_lock(row):
    """The verdict's count of the classes left out as they need a lock, or nothing without one."""
    n = len({c for l in row["left_out"] if l.get("lock") for c in l["classes"]})
    return f", {n} class{'' if n == 1 else 'es'} that need{'s' if n == 1 else ''} a lock left out" if n else ""


def credited(name, report, out):
    """case -> the score both nodes gave, for each case of a report; its problems go to `out`."""
    if not (report.get("dashd") or {}).get("version"):
        out.append(f"{name}: names no dashd version")
        return {}
    found = {}
    for case, run in report["cases"].items():
        if "error" in run:
            out.append(f"{name}: penalty:{case}: {run['error']}")
        elif run["dashd"] != run["rdashd"]:
            out.append(f"{name}: penalty:{case}: the nodes differ")
        else:
            lines = [m for l in run["dashd"]["case"]["lines"] if (m := SCORED.match(l))]
            last = run["dashd"]["case"]["scores"][-1]
            score = int(lines[0].group(1)) if len(lines) == 1 else 0 if not lines else None
            if score is None or last not in (score, None) or (last is None and score < 100):
                out.append(f"{name}: penalty:{case}: the log and the peer's score do not agree")
            elif any(run["dashd"]["control"]["scores"]) or run["dashd"]["control"]["lines"]:
                out.append(f"{name}: penalty:{case}: the control scores")
            else:
                found[case] = score
    return found


def claim(row, found, out):
    """(state, line) of the plane's row over `found`, the cases credited."""
    parts, done = [], 0
    for pair in row["pairs"]:
        hit = [c for c in pair.get("cases", []) if c in found]
        for case in hit:
            if found[case] != pair["score"]:
                out.append(f"penalty:{case}: scored {found[case]}, not Core's {pair['score']}")
        hit = [c for c in hit if found[c] == pair["score"]]
        if missing := [c for c in pair.get("cases", []) if c not in hit]:
            parts.append(f"{pair['pair']} OPEN (no report credits {', '.join(missing)})")
        elif not hit:
            parts.append(f"{pair['pair']} OPEN ({pair['open']})")
        else:
            done += 1
            parts.append(f"{pair['pair']} = {pair['score']}" + (f" by {len(hit)} cases" if len(hit) > 1 else ""))
    parts += [*map(left_out_line, row["left_out"]), *map(out_of_scope_line, row["out_of_scope"])]
    total = len(row["pairs"])
    state = "covered" if total and done == total else "partial" if done else "unfilled"
    return state, f"{done} of {total} pairs; " + "; ".join(parts)
