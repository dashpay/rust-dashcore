"""Per-start argv records from a dashd debug.log, and their classification (plan §3.1, C1-C3).

Core logs every start's args (util/system.cpp ArgsManager::LogArgs):
    Config file arg: [<section>] <key>=<value>
    Setting file arg: <key> = <json>
    Command-line arg: <key>=<value>
with a string value written as JSON, a SENSITIVE one as ****, a negated one as false. Each start
begins with "Dash Core version". A config-file or command-line arg is recorded as "-key=value"
("-section.key=value" for a config-file section), the value unquoted and the **** kept. A settings-file
(settings.json) arg is recorded apart, as "-key=<json>"; only `wallet` and Core's `_warning_` comment may come from
there (§11 OD-CP-307).
"""
import json
import re

ARG_LINE = re.compile(r"(Command-line|Config file) arg: (?:\[([\w-]+)\] )?([\w-]+)=(.*)$")
SETTING_LINE = re.compile(r"Setting file arg: (\S+) = (.*)$")
# `wallet` is the framework's createwallet(load_on_startup=True); `_warning_` is the comment Core's WriteSettings
# puts in every settings.json (util/settings.cpp:133-136) and ReadSettingsFile ignores (util/system.cpp:477-481).
SETTINGS_HARNESS_KEYS = {"wallet", "_warning_"}
START_LINE = "Dash Core version "

CHAIN_KEYS = {
    "sporkaddr", "vbparams", "dip3params", "testactivationheight", "prune", "minsporkkeys", "budgetparams",
    "highsubsidyblocks", "highsubsidyfactor", "powtargetspacing", "regtest",
}
CHAIN_PREFIXES = ("llmq",)
# The functional-test framework's own args (test_node.py, util.py write_config, DashTestFramework).
HARNESS_KEYS = {
    "datadir", "port", "uacomment", "par", "parbls", "maxsigcachesize", "mocktime", "masternodeblsprivkey",
    "sporkkey", "connect", "listen", "bind", "whitelist", "tinyblk", "fallbackfee", "server", "keypool",
    "discover", "dnsseed", "fixedseeds", "listenonion", "peertimeout", "printtoconsole", "upnp", "natpmp",
    "shrinkdebugfile", "unsafesqlitesync", "wallet", "walletdir", "disablewallet", "createwalletbackups",
    "v2transport",
}
HARNESS_PREFIXES = ("rpc", "debug", "log")
NODE0_ONLY = {"blockversion"}
REGTEST = "-regtest=1"


def parse_start_records(text):
    """[{"args": [...], "settings_file": [...]} per start], each list sorted, from a debug.log's text."""
    starts = []
    for line in text.splitlines():
        if START_LINE in line:
            starts.append({"args": [], "settings_file": []})
            continue
        if not starts:
            continue
        if m := ARG_LINE.search(line):
            _, section, key, raw = m.groups()
            value = json.loads(raw) if raw.startswith('"') else raw
            starts[-1]["args"].append(f"-{section + '.' if section else ''}{key}={value}")
        elif m := SETTING_LINE.search(line):
            starts[-1]["settings_file"].append(f"-{m.group(1)}={m.group(2)}")
    return [{k: sorted(v) for k, v in s.items()} for s in starts]


def parse_starts(text):
    """[[arg, ...] per start], each sorted: the config-file and command-line args."""
    return [s["args"] for s in parse_start_records(text)]


def settings_unclassified(settings_args):
    """Settings-file args other than SETTINGS_HARNESS_KEYS; any of them fails the start (fail closed)."""
    return sorted(a for a in settings_args if split_arg(a)[0] not in SETTINGS_HARNESS_KEYS)


def split_arg(arg):
    """(key without '-' and section, value) of "-[section.]key=value"."""
    key, _, value = arg[1:].partition("=")
    return key.rpartition(".")[2], value


def _known(key):
    return key in CHAIN_KEYS | HARNESS_KEYS | NODE0_ONLY or key.startswith(CHAIN_PREFIXES + HARNESS_PREFIXES)


def is_negated(arg):
    key, _ = split_arg(arg)
    return key.startswith("no") and not _known(key) and _known(key[2:])


def has_section(arg):
    return "." in arg[1:].partition("=")[0]


def base_key(arg):
    """The key of "-[section.]key=value", with "-no<key>" read as <key> negated."""
    key, _ = split_arg(arg)
    return key[2:] if is_negated(arg) else key


def classify(arg, node):
    """"CHAIN", "HARNESS" or None (unclassified) for one arg of node `node`."""
    key = base_key(arg)
    if key in CHAIN_KEYS or key.startswith(CHAIN_PREFIXES):
        return "CHAIN"
    if key in HARNESS_KEYS or key.startswith(HARNESS_PREFIXES) or (key in NODE0_ONLY and node == 0):
        return "HARNESS"
    return None


def chain_args(args, node):
    """The start's CHAIN args, sorted, without the network selector."""
    return sorted(a for a in args if classify(a, node) == "CHAIN" and a != REGTEST)


def unclassified(args, node):
    return sorted(a for a in args if classify(a, node) is None)


def refused(args, prefixes):
    """Args whose key starts with one of `prefixes` (each like "-prune")."""
    return sorted(a for a in args if any(("-" + base_key(a)).startswith(p) for p in prefixes))
