"""The M4 and M5 claims' reject evidence (PLAN M5 exit 4; the O10 plan §5.3), loaded by l3-census.py.

A claim row is a reject string or key, and its sites are the Core lines that raise it. A site is
bound to every case that names it by its occurrence, `<file>:<function>#<n>:<reason>`:
  seed   `<cut>:<seed path>`: an evo target's `evo.reject.*` seed, by the op table that names the
         site it breaks (node-l1/census/evo-rejects.json), or the chain seed O2b-4's overlay
         requires for the key on S0;
  case   `case:<name>`: a block of node-l1's payload table (node-l1/census/payload-rejects.json);
  mempool `mempool:<name>`: a transaction given to a live dashd's and rdashd's mempool
         (node-l1/census/mempool-rejects.json).
A site only MemPoolAccept has takes the last kind alone, and every other site takes the first two:
no mempool case shows what a block meets, nor the other way round.
An evo edge (`@E-evo:`) is a call, not a reject: its cases are those refused at a site below the
call, which l3-census.py derives from Core's sources (`edge_sites`). A case refused before the
call, in its own statement or below another edge, shows nothing of it.
A site that no block reaches is in unreachable-<tag>.toml with the Core lines that show it.
Which of two sites with one reason a case or a seed reaches, and that a site is unreachable, rest
on reading Core: a tag move reads them again, and o10-check holds the names and lines to the tag.

The binding is generated and proves nothing by itself: a claim counts a site covered only from a
reject report (node-l1's `chain_rejects` example for blocks, `mempool_rejects` for the mempool) at
the claimed head, where one of the site's own cases credited its occurrence, with Core and the node
refusing alike. The plane
`peer-penalty` has pairs of its own instead of sites (l3_penalty.py), and a third report,
`peer_penalties`. A row is
  covered       every site a block can reach is;
  unreachable   it has no such site;
  partial       some of its sites are covered or unreachable, the rest open;
  unfilled      no site is.
"""

import importlib.util
import json
from pathlib import Path
import re
import tomllib

_spec = importlib.util.spec_from_file_location("l3_o2b4", Path(__file__).resolve().with_name("l3_o2b4.py"))
l3_o2b4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(l3_o2b4)
_spec = importlib.util.spec_from_file_location("l3_penalty", Path(__file__).resolve().with_name("l3_penalty.py"))
l3_penalty = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(l3_penalty)

FIXTURE_DIR = l3_o2b4.FIXTURE_DIR
CENSUS_DIR = l3_o2b4.CENSUS_DIR
SEED_DIR = l3_o2b4.SEED_DIR
SCHEMA = "l3-rejects/1"
MEMPOOL_SCHEMA = "l3-mempool-rejects/1"
# The chain cut whose overlay cells the claims take: one leg is enough to show a site refused alike.
CHAIN_CUT = "S0"
# The class every reject of the payload table carries in a block (BlockValidationResult).
BLOCK_CLASS = "consensus"
# A Core line in a note's `why`, the file by its path below src/, as `site` has it.
CORE_CITE = re.compile(r"(?<![\w./-])((?:[a-z_0-9]+/)*[a-z_0-9]+\.(?:cpp|h)):(\d+)(?:-(\d+))?")
# What unreachable-<tag>.toml says of a site, and the field a bound site carries it in.
SITE_NOTES = ("unreachable", "not_a_reject", "open")
NO_CASE = "no case"
# The `path` of a site only MemPoolAccept has, and what its cases' names begin with.
MEMPOOL = "mempool"
ROW_STATES = ("covered", "unreachable", "partial", "unfilled")


def fixture_names(tag):
    return {"sites": f"reject-sites-{tag}.json", "notes": f"unreachable-{tag}.toml",
            "o2b4": f"o2b4-overlay-{tag}.json"}


def inputs(tag, sites=None):
    """The binding's inputs at `tag`, and their texts by file name; `sites` replaces the checked-in
    site table (o10-check's own scan). `seeds` lists the public reject seeds that exist."""
    paths = {k: FIXTURE_DIR / name for k, name in fixture_names(tag).items()}
    paths |= {k: CENSUS_DIR / f"{k}-rejects.json" for k in ("evo", "payload", MEMPOOL)}
    texts = {k: l3_o2b4.dumps(sites) if k == "sites" and sites is not None else path.read_text()
             for k, path in paths.items()}
    values = {k: tomllib.loads(t) if k == "notes" else json.loads(t) for k, t in texts.items()}
    values["seeds"] = {f"{prof['target']}/{path.name}" for prof in l3_o2b4.EVO_PROFILES.values()
                       for path in (SEED_DIR / prof["target"]).glob("evo.reject.*.prog")}
    return values, {paths[k].name: t for k, t in texts.items()}


def function_of(occurrence):
    """`cbtx.cpp:CheckCbTx#2:bad-cbtx-height` -> `CheckCbTx`."""
    return re.split("[#@]", occurrence.split(":", 1)[1], maxsplit=1)[0]


def reason_of(occurrence):
    return occurrence.rsplit(":", 1)[-1]


def mempool_evidence(values):
    """Each mempool-only occurrence's cases, sorted."""
    found = {}
    for row in values[MEMPOOL]["cases"]:
        if "occurrence" in row:
            found.setdefault(row["occurrence"], []).append(f"{MEMPOOL}:{row['case']}")
    return {occurrence: sorted(cases) for occurrence, cases in found.items()}


def evidence(values):
    """Each occurrence's block cases, sorted."""
    found = {}
    for cut, prof in l3_o2b4.EVO_PROFILES.items():
        for row in values["evo"]["rejects"]:
            seed = f"{prof['target']}/{row['row']}.prog"
            if seed in values["seeds"] and row.get("at_v24", prof["v24"]) == prof["v24"]:
                found.setdefault(row["occurrence"], set()).add(f"{cut}:{seed}")
    for row in values["o2b4"]["rows"]:
        cell = row.get(CHAIN_CUT, {})
        if cell.get("status") == "required":
            found.setdefault(row["key"], set()).add(f"{CHAIN_CUT}:{cell['seed']}")
    for row in values["payload"]["cases"]:
        found.setdefault(row["occurrence"], set()).add(f"case:{row['case']}")
    return {occurrence: sorted(cases) for occurrence, cases in found.items()}


def site_notes(values):
    """Each noted site's (kind, why)."""
    return {e["site"]: (kind, e["why"]) for kind in SITE_NOTES for e in values["notes"].get(kind, [])}


def bind(rows, values, comments, atmp):
    """`rows`, deferrals of claims(), each with its sites bound and its status. `comments` and
    `atmp` are the tree's sites of that kind."""
    found, pooled, notes = evidence(values), mempool_evidence(values), site_notes(values)
    return [row if "plane" in row else bound_row(row, values["sites"], found, pooled, notes, comments, atmp)
            for row in rows]


def bound_row(row, tables, found, pooled, notes, comments, atmp):
    """A key is its own site, a wrapper key's cases are its callee's and an evo edge's those of the
    sites below it; a string has one site per Core line. A site in `atmp` takes `pooled` cases."""
    table, sites = tables["sites"], []
    if "key" in row:
        key = row["key"]
        if "@W:" in key:
            callee = key.split("@W:")[1]
            names = sorted(o for o in found if function_of(o) == callee)
        elif "@E-evo:" in key:
            names = [name for site in tables["edges"][key] for name in table[site]]
        else:
            names = [key]
        sites.append(bound_site(key, names, found, {}, NO_CASE))
    for site in row.get("sites", []):
        if site in comments:
            sites.append({"site": site, "not_a_reject": "a comment"})
            continue
        if site in atmp:
            bound = bound_site(site, table.get(site, []), pooled, notes, "no mempool case")
            sites.append({"site": site, "path": MEMPOOL, **bound})
        else:
            sites.append(bound_site(site, table.get(site, []), found, notes, NO_CASE))
    out = {k: v for k, v in row.items() if k != "sites"}
    out["status"] = row_state(["cases" if "cases" in s else "open" if "open" in s else "unreachable"
                               for s in sites if "not_a_reject" not in s], "cases", "bound")
    out["sites"] = sites
    return out


def bound_site(site, names, found, notes, reason):
    """A site under its occurrence names: its cases, or what the notes say of it, or `reason`."""
    names = [n for n in names if n in found] or names
    out = {"site": site, **({"occurrences": names} if names and names != [site] else {})}
    if cases := sorted({c for n in names for c in found.get(n, [])}):
        return {**out, "cases": cases}
    kind, why = notes.get(site, ("open", reason))
    return {**out, kind: why}


def row_state(states, done, full):
    """A row's state from its sites' states (`done`, "unreachable" or open): `full` where every
    reachable site is done."""
    if not states or set(states) == {"open"}:
        return "unfilled"
    if "open" in states:
        return "partial"
    return full if done in states else "unreachable"


def problems(values, rows, keys, others):
    """Why the inputs do not stand: a case naming a site neither the tag nor a key has (but for the
    reasons in `others`, which no claim row holds), a block case on a site only the mempool has or a
    mempool case on another, a note on a site no row has or with another
    reason, a site both noted and named by a case, and a note at odds with the tag's reject calls."""
    out = []
    sites = values["sites"]["sites"]
    named = {n for names in sites.values() for n in names} | set(keys)
    found = evidence(values)
    for occurrence, cases in sorted(found.items()):
        if occurrence not in named and reason_of(occurrence) not in others:
            out.append(f"{cases[0]}: {occurrence} is no reject of the tag")
    pooled = {n for r in rows for s in r.get("sites", []) if s.get("path") == MEMPOOL for n in s.get("occurrences", [])}
    out += [f"{cases[0]}: {o} is a site only the mempool has" for o, cases in sorted(found.items()) if o in pooled]
    out += [f"{cases[0]}: {o} is no site of the mempool's own"
            for o, cases in sorted(mempool_evidence(values).items()) if o not in pooled]
    listed = {site: r["template"] for r in rows if "template" in r for site in (s["site"] for s in r["sites"])}
    seen = set()
    for kind in SITE_NOTES:
        for e in values["notes"].get(kind, []):
            site, why = e.get("site"), e.get("why", "")
            if site in seen:
                out.append(f"{site}: noted twice")
            seen.add(site)
            if listed.get(site) != e.get("reason"):
                out.append(f"{site}: noted as {e.get('reason')}, the claim rows have {listed.get(site)}")
            if not why or (kind != "open" and not CORE_CITE.search(why)):
                out.append(f"{site}: {kind} without the Core lines that show it")
            if any(n in found for n in sites.get(site, [])):
                out.append(f"{site}: noted {kind}, and a case names it")
            if kind != "not_a_reject" and site not in sites:
                out.append(f"{site}: noted {kind}, and it is no reject call")
            if kind == "not_a_reject" and site in sites:
                out.append(f"{site}: noted {kind}, and it is a reject call")
    return out


def cite_problems(values, source):
    """The notes' Core citations that are not there: `source(path)` is the lines of the Core file at
    `path` below src/, none if the tag has no such file. An open site claims nothing, so it may cite
    none."""
    return missing_lines([(e["site"], e["why"]) for kind in SITE_NOTES for e in values["notes"].get(kind, [])
                          if kind != "open" or CORE_CITE.search(e["why"])], source)


def missing_lines(notes, source):
    """The Core lines cited in `notes`, each (what it is of, why), that `source` has not or has
    blank, and the notes that cite none."""
    out = []
    for what, why in notes:
        cites = CORE_CITE.findall(why)
        if not cites:
            out.append(f"{what}: cites no Core line")
        for name, first, last in cites:
            lines = source(name)
            for n in range(int(first), int(last or first) + 1):
                if n > len(lines) or not lines[n - 1].strip():
                    out.append(f"{what}: {name}:{n} is not a line of the tag")
    return out


def credited(reports, head, schemas=(SCHEMA, MEMPOOL_SCHEMA)):
    """(occurrence -> the cases that credited it, the peer-score cases' scores, the problems) over
    reports of `schemas`."""
    found, scored, out = {}, {}, []
    for name, report in reports.items():
        if report.get("schema") not in schemas:
            out.append(f"{name}: not a reject report ({report.get('schema')!r}, not {' or '.join(schemas)})")
            continue
        if report.get("head") != head:
            out.append(f"{name}: head {report.get('head')}, not the claimed head {head}")
            continue
        if report["schema"] == l3_penalty.SCHEMA:
            scored |= l3_penalty.credited(name, report, out)
            continue
        if report["schema"] == MEMPOOL_SCHEMA:
            for occurrence, case in mempool_credited(name, report, out):
                found.setdefault(occurrence, set()).add(case)
            continue
        for cut, seeds in report["seeds"].items():
            for seed, run in seeds.items():
                if run["end"] != "Done":
                    out.append(f"{name}: {cut}:{seed} ends {run['end']}")
                    continue
                for occurrence in run["credited"]:
                    found.setdefault(occurrence, set()).add(f"{cut}:{seed}")
        for case, run in report["cases"].items():
            occurrence = run.get("occurrence", "")
            if "error" in run:
                out.append(f"{name}: case:{case}: {run['error']}")
            elif not carries(run["reply"], reason_of(occurrence)):
                out.append(f"{name}: case:{case}: the reply {run['reply']!r} does not carry {occurrence}")
            elif run["class"] != BLOCK_CLASS:
                out.append(f"{name}: case:{case}: class {run['class']}, not {BLOCK_CLASS}")
            else:
                found.setdefault(occurrence, set()).add(f"case:{case}")
    return found, scored, out


def mempool_credited(name, report, out):
    """(occurrence, case) for each case of a mempool report that credits one; its problems go to
    `out`. A case is credited by what `sendrawtransaction` said: `testmempoolaccept` has no reject
    string of its own for a missing input. That is the reason alone or with a count, as the
    mempool's own sites give it: another site may give the same reason with other text."""
    if not (report.get("dashd") or {}).get("version"):
        out.append(f"{name}: names no dashd version")
        return
    for case, run in report["cases"].items():
        label = f"{MEMPOOL}:{case}"
        if "error" in run:
            out.append(f"{name}: {label}: {run['error']}")
            continue
        if "occurrence" not in run:
            continue
        message = (run.get("send_error") or {}).get("message", "")
        if run["reply"].get("allowed") is not False:
            out.append(f"{name}: {label}: the reply {run['reply']} is no refusal")
        elif not re.fullmatch(re.escape(reason_of(run["occurrence"])) + r"(, \d+)?", message):
            out.append(f"{name}: {label}: the error {message!r} is not that of {run['occurrence']}")
        else:
            yield run["occurrence"], label


def carries(text, reason):
    """Whether a reply carries `reason` whole (node-l1's `census::carries`)."""
    return text.startswith(reason) and not re.match("[A-Za-z0-9_-]", text[len(reason):])


def answered_by(reports):
    """The dashd versions the live nodes' reports name, for the verdict line."""
    out = ""
    for schema, what in ((MEMPOOL_SCHEMA, "mempool cases"), (l3_penalty.SCHEMA, "peer scores")):
        versions = sorted({str((r.get("dashd") or {}).get("version")) for r in reports.values()
                           if r.get("schema") == schema})
        out += f"; {what} on dashd {', '.join(versions)}" if versions else ""
    return out


def row_name(row):
    return row.get("key") or row.get("template") or f"plane {row['plane']}"


def claim(manifest, reports, head):
    """The claim over reject reports: (problems, each row's line, totals), the totals a count of
    rows by state."""
    found, scored, out = credited(reports, head, manifest["evidence"])
    lines, totals = [], dict.fromkeys(ROW_STATES, 0)
    for row in manifest["rows"]:
        name = row_name(row)
        if "pairs" in row:
            state, line = l3_penalty.claim(row, scored, out)
            totals[state] += 1
            lines.append(f"{state} {name}: {line}")
            continue
        if "plane" in row:
            lines.append(f"{row['status']} {name}: {row['slice']}, {row['milestone']}, untested")
            totals["unfilled"] += row["status"] == "unfilled"
            continue
        states, parts = [], []
        for site in row["sites"]:
            names = site.get("occurrences", [site["site"]])
            pooled = site.get("path") == MEMPOOL
            ran = {c for n in names for c in found.get(n, ()) if c.startswith(f"{MEMPOOL}:") == pooled}
            hit = sorted(set(site.get("cases", [])) & ran)
            if "not_a_reject" in site:
                parts.append(f"{site['site']} is no reject ({site['not_a_reject']})")
                continue
            if "unreachable" in site:
                states.append("unreachable")
                parts.append(f"{site['site']} unreachable ({site['unreachable']})")
                if ran:
                    out.append(f"{site['site']}: unreachable, and {sorted(ran)[0]} reached it")
            elif hit:
                states.append("covered")
                parts.append(f"{site['site']} by {', '.join(hit)}")
            else:
                states.append("open")
                why = "no report ran " + ", ".join(site["cases"]) if "cases" in site else site["open"]
                parts.append(f"{site['site']} OPEN ({why})")
        state = row_state(states, "covered", "covered")
        totals[state] += 1
        lines.append(f"{state} {name}: " + "; ".join(parts))
    return out, lines, totals
