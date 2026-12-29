#!/usr/bin/env python3
"""rehearse.py: the page's steps on a devnet of ten small nodes, in a container with systemd (rehearse.sh starts it).

A devnet and not regtest, because it takes public addresses only, as testnet does. One machine has five masternodes on one public address,
installed with fleet.py: mn1 to mn4 with rdashd, and mn5, the drill's, with dashd first. Four dashd masternodes and a miner are the
rest of the network. Then soak.py samples, hotswap.py takes mn5 to rdashd and back, and soak.py judges.
"""
import json, os, re, signal, subprocess, sys, threading, time
from pathlib import Path

HERE, TOOLS = Path(__file__).resolve().parent, Path(os.environ["TOOLS"])
ROOT, FLEET, SOAK, STATE = Path("/root/net"), Path("/etc/mn-fleet.toml"), Path("/etc/mn-soak.toml"), Path("/root/state")
OURS, SECONDS, DKGS = "45.32.10.10", float(os.environ.get("BLOCK_SECONDS", "6")), os.environ.get("DKGS", "3")
PORTS = {"mn1": 19999, "mn2": 20001, "mn3": 20003, "mn4": 20005, "mn5": 20007}
CORE = {"node0": ("45.32.20.1", 18000)} | {f"core{i}": (f"45.32.2{i}.10", 18000 + i) for i in range(1, 5)}
DEVNET = ["highsubsidyblocks=200", "highsubsidyfactor=1000", "minimumdifficultyblocks=4096", "dnsseed=0", "fixedseeds=0"]
failed, stop_mining, quiet = [], threading.Event(), threading.Event()


def say(*words):
    print(time.strftime("%H:%M:%S", time.gmtime()), *words, flush=True)


def expect(what, ok, detail=""):
    say("ok  " if ok else "FAIL", what, detail)
    if not ok:
        failed.append(what)


def run(*command, ok=(0,), **options):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)
    if done.returncode not in ok:
        raise RuntimeError(f"{command}: {done.returncode} {done.stdout[-800:]} {done.stderr[-800:]}")
    return done


def ask(command, *words):
    done = subprocess.run([*map(str, command), *map(str, words)], capture_output=True, text=True)
    if done.returncode:
        return None
    try:
        return json.loads(done.stdout)
    except ValueError:
        return done.stdout.strip()


def core(name, *words):
    return ask(["/usr/bin/dash-cli", f"-datadir={ROOT / name}"], *words)


def ours(name, *words, program=None):
    program = program or serving(name) or "rdashd"
    return ask([f"/usr/bin/{'rdash-cli' if program == 'rdashd' else 'dash-cli'}", f"-conf=/etc/{program}-{name}/serve.conf",
                f"-datadir=/var/lib/{program}-{name}"], *words)


def active(unit):
    return subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()


def serving(name):
    return next((p for p in ("rdashd", "dashd") if active(f"{p}@{name}") in ("active", "deactivating")), None)


def fleet(*words, **options):
    return run(sys.executable, HERE / "fleet.py", FLEET, *words, **options)


def soak(*words, **options):
    return run(sys.executable, HERE / "soak.py", SOAK, *words, **options)


def wait(what, probe, limit=240):
    until = time.time() + limit
    while not (got := probe()):
        if time.time() > until:
            raise RuntimeError(f"not in {limit} s: {what}")
        time.sleep(1)
    say(what)
    return got


def start_core(name, *extra):
    ip, port = CORE[name]
    (ROOT / name).mkdir(parents=True, exist_ok=True)
    lines = ["devnet=rl4", *extra, "[devnet]", *DEVNET, f"port={port}", f"bind={ip}:{port}", f"externalip={ip}", f"rpcport={28000 + port - 18000}", "txindex=1",
             "listenonion=0", "deprecatedrpc=create_bdb", "watchquorums=1", "debug=llmq", "debug=llmq-dkg", "debug=netconn"]
    if name != "node0":
        lines += ["disablewallet=1", f"addnode={CORE['node0'][0]}:18000"]
    (ROOT / name / "dash.conf").write_text("\n".join(lines) + "\n")
    run("/usr/bin/dashd", f"-datadir={ROOT / name}", "-daemonwait")


def write_fleet(options, registered):
    text = [f'network = "devnet=rl4"\naddress = "{OURS}"\noptions = {json.dumps(options)}',
            f"section_options = {json.dumps([*DEVNET, f"addnode={CORE['node0'][0]}:18000"])}"]
    text += [f'[[masternode]]\nname = "{n}"\nport = {p}\npro_tx_hash = "{registered.get(n, "")}"' + ("\ndrill = true" if n == "mn5" else "") for n, p in PORTS.items()]
    FLEET.write_text("\n".join(text) + "\n")


def miner(address):
    """A block every few seconds, but none while one of ours still does mnsync: that needs 30 s without a new block."""
    while not stop_mining.is_set():
        since = time.time()
        while time.time() - since < 50 and any((ours(n, "mnsync", "status") or {"IsSynced": True})["IsSynced"] is False for n in PORTS):
            time.sleep(1)
        if not quiet.is_set():
            core("node0", "generatetoaddress", 1, address)
        stop_mining.wait(SECONDS)


def sampler():
    while not stop_mining.is_set():
        done = subprocess.run([sys.executable, HERE / "soak.py", SOAK, "sample"], capture_output=True, text=True)
        if done.returncode or done.stdout:
            say("sample:", done.returncode, (done.stdout + done.stderr).strip()[-600:])
        stop_mining.wait(15)


def judge():
    done = soak("judge", ok=(0, 1, 2))
    say("judge:\n" + done.stdout)
    return done.stdout


def swap(to, settings, **options):
    done = subprocess.run([sys.executable, TOOLS / "hotswap.py", settings, "swap", "--to", to], capture_output=True, text=True, **options)
    say(f"hotswap.py to {to}: exit {done.returncode}\n" + "\n".join(done.stdout.splitlines()[-14:]))
    return done.returncode


def reconnect(name):
    """Not a step on testnet. A node that has just started ignores the masternode proof on connections it makes before mnsync is done, and
    the other side, which has its proof, makes no new one. Those are up to eight peers: few of a quorum's 50 members, but half of the nine here."""
    expect(f"{name} connects anew", ours(name, "setnetworkactive", "false") is False)
    time.sleep(2)
    expect(f"{name} has its peers back", ours(name, "setnetworkactive", "true") is True and wait("peers", lambda: (ours(name, "getconnectioncount") or 0) > 4))


def alone(program):
    other = "dashd" if program == "rdashd" else "rdashd"
    expect(f"mn5 is with {program} and {other} is at rest", active(f"{program}@mn5") == "active" and active(f"{other}@mn5") in ("inactive", "failed"))


def network():
    for ip in {OURS, *(ip for ip, _ in CORE.values())}:
        run("ip", "addr", "add", f"{ip}/32", "dev", "lo")


def main():
    network()
    start_core("node0")
    core("node0", "createwallet", "w", "false", "false", "", "false", "false", "true")
    address, spork = core("node0", "getnewaddress"), core("node0", "getnewaddress")
    wif = core("node0", "dumpprivkey", spork)
    core("node0", "stop")
    wait("the miner's node ended", lambda: not subprocess.run(["pgrep", "-f", "datadir=/root/net/node0"], capture_output=True).stdout)
    start_core("node0", f"sporkaddr={spork}", f"sporkkey={wif}")
    core("node0", "generatetoaddress", 120, address)

    say("2. install from the archive")
    write_fleet([f"sporkaddr={spork}", "debug=netconn"], {})
    print(fleet("install", os.environ["ARCHIVE"], "--dashd", os.environ["DASHD_BIN"]).stdout, flush=True)
    first = {n: "dashd" if n == "mn5" else "rdashd" for n in PORTS}
    run("systemctl", "enable", "--now", *(f"{p}@{n}" for n, p in first.items()))
    run("systemctl", "start", "rdashd@mn5")
    expect("starting mn5's other unit stops the first", active("dashd@mn5") == "inactive" and active("rdashd@mn5") == "active")
    run("systemctl", "start", "dashd@mn5")
    core("node0", "generatetoaddress", 1, address)
    wait("ours follow the chain", lambda: all(ours(n, "getblockcount") == core("node0", "getblockcount") for n in PORTS))

    keys, registered = {n: core("node0", "bls", "generate") for n in [*PORTS, *list(CORE)[1:]]}, {}
    for name, key in keys.items():
        ip, port = CORE.get(name) or (OURS, PORTS[name])
        if name in PORTS:
            print(fleet("key", name, input=key["secret"] + "\n").stdout.strip(), flush=True)
            expect(f"{name}: the public key fits", key["public"] in fleet("key", name, input=key["secret"] + "\n").stdout)
            run("systemctl", "restart", f"{first[name]}@{name}")
        else:
            start_core(name, f"sporkaddr={spork}", f"masternodeblsprivkey={key['secret']}")
    wait("mnsync is done", lambda: all((ours(n, "mnsync", "status") or {}).get("IsSynced") for n in PORTS))
    print(fleet("check", ok=(0, 1)).stdout, flush=True)
    for name, key in keys.items():
        ip, port = CORE.get(name) or (OURS, PORTS[name])
        owner = core("node0", "getnewaddress")
        registered[name] = core("node0", "protx", "register_fund", core("node0", "getnewaddress"), f'["{ip}:{port}"]', owner, key["public"], owner, 0, address)
        core("node0", "generatetoaddress", 1, address)
    write_fleet([f"sporkaddr={spork}", "debug=netconn"], registered)
    fleet("install", os.environ["ARCHIVE"])
    core("node0", "generatetoaddress", 3, address)
    wait("all READY", lambda: all((ours(n, "masternode", "status") or {}).get("state") == "READY" for n in PORTS))
    SOAK.write_text(f'state = "{STATE}"\nmagic = "e2caffce"\ncli = ["/usr/bin/dash-cli", "-datadir={ROOT}/node0"]\ndisk_floor_gb = 1\nevonodes = 0\n[[host]]\nname = "a"\n'
                    f'fleet = ["{sys.executable}", "{HERE}/fleet.py", "{FLEET}"]\n')
    wait("mnsync is done", lambda: all((ours(n, "mnsync", "status") or {}).get("IsSynced") for n in PORTS) and
         all(core(n, "mnsync", "status")["IsSynced"] for n in CORE))
    done = fleet("check", ok=(0, 1))
    print(done.stdout, flush=True)
    expect("fleet.py check says READY for each", done.returncode == 0)
    expect("the five ports answer as seen from another address", soak("reach", *(f"{OURS}:{p}" for p in PORTS.values()), ok=(0, 1)).returncode == 0)
    for name in core("node0", "spork", "show"):
        if name.split("_")[1] in ("2", "3", "17", "19", "21", "23"):
            core("node0", "sporkupdate", name, 0)
    time.sleep(5)

    say("3. the clock starts")
    soak("sample")
    soak("sample")
    print(soak("start").stdout, flush=True)
    for job in lambda: miner(address), sampler:
        threading.Thread(target=job, daemon=True).start()
    payer = lambda: [core("node0", "sendtoaddress", address, 1) for _ in range(3)]
    wait("a DKG of each type is in the chain", lambda: {"llmq_devnet", "llmq_devnet_dip0024"} <= {q["type"] for q in core("node0", "quorum", "memberof", registered["mn5"], 9)}, 1500)
    payer()

    say("4. the hot swap, both ways")
    settings = Path("/etc/mn-swap-mn5.toml")
    settings.write_text(f'mn_swap = "{TOOLS}/mn-swap.py"\n' + fleet("swap-settings", "mn5").stdout +
                        f'[observer]\ncli = ["/usr/bin/dash-cli", "-datadir={ROOT}/node0"]\nlog = "{ROOT}/node0/devnet-rl4/debug.log"\n')
    for to, old in ("rdashd", "dashd"), ("dashd", "rdashd"):
        slow = threading.Thread(target=slow_to_close, args=(old,))
        slow.start()
        expect(f"swap to {to}, with a {old} that takes two minutes to close", swap(to, settings) == 0)
        slow.join()
        alone(to)
        reconnect("mn5")
        for command in ("stop", old), ("disable", old), ("enable", to):
            run("systemctl", command[0], f"{command[1]}@mn5")
        payer()
        done = subprocess.run([sys.executable, TOOLS / "hotswap.py", settings, "watch", "--dkgs", DKGS, "--minutes", "40"], capture_output=True, text=True)
        expect(f"{DKGS} DKGs of each type with {to}", done.returncode == 0, "\n" + "\n".join(done.stdout.splitlines()[-9:]))

    say("5. the verdict")
    time.sleep(20)
    text = judge()
    expect("the hot swap passes in both directions", len(re.findall(r"(?m)^PASS mn5 ", text)) == 3)
    expect("nothing failed", "FAIL" not in text)
    expect("DKGs, shares and payments are counted", all(f"PASS {what}" in text for what in ("each one's ChainLock", "each one was paid")) and "0 of 0" not in text)
    print(soak("status", ok=(0, 1)).stdout, flush=True)

    say("an alarm: mn3 is killed, mn4 is stopped")
    os.kill(int(run("systemctl", "show", "--property=MainPID", "--value", "rdashd@mn3").stdout), signal.SIGKILL)
    run("systemctl", "stop", "rdashd@mn4")
    time.sleep(75)
    done = soak("status", ok=(0, 1))
    print(done.stdout, flush=True)
    expect("both alarms are raised", done.returncode == 1 and "mn3 ended and was started again" in done.stdout and "mn4 isn't READY" in done.stdout)
    stop_mining.set()
    run("systemctl", "enable", "dashd@mn5", "rdashd@mn5")
    Path("/root/rebooted").write_text(json.dumps(failed))


def slow_to_close(program):
    """SIGSTOP as soon as systemd stops the unit, and SIGCONT two minutes later: longer than systemd's usual 90 s.

    No block meanwhile: on testnet two minutes are less than one block, here they would be a whole DKG."""
    until = time.time() + 1800
    while time.time() < until:
        if active(f"{program}@mn5") == "deactivating":
            pid = int(run("systemctl", "show", "--property=MainPID", "--value", f"{program}@mn5").stdout)
            if pid:
                quiet.set()
                os.kill(pid, signal.SIGSTOP)
                say(f"{program} stands still for two minutes while it closes")
                time.sleep(120)
                os.kill(pid, signal.SIGCONT)
                quiet.clear()
            return
        time.sleep(0.02)


def after_reboot():
    failed.extend(json.loads(Path("/root/rebooted").read_text()))
    time.sleep(30)
    states = {p: active(f"{p}@mn5") for p in ("dashd", "rdashd")}
    expect("both of mn5's units are enabled, and only one runs after a restart of the machine", sorted(states.values()) == ["active", "inactive"], states)
    processes = subprocess.run(["pgrep", "-fc", r"/usr/bin/r?dashd .*-mn5/"], capture_output=True, text=True).stdout.strip()
    expect("one process has mn5's key", processes == "1", processes)
    expect("the others came back too", all(active(f"rdashd@mn{i}") == "active" for i in range(1, 5)))
    say("RESULT", f"FAILED: {failed}" if failed else "every step passed")


if __name__ == "__main__":
    after_reboot() if Path("/root/rebooted").exists() else main()
