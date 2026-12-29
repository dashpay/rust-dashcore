"""Masternode metrics (PRD metrics 14-18).

mn-coinjoin-regtest covers metric 18: dsa -> dsc success latency, sessions per
hour at saturation and CPU per session, for sessions of one denomination and
one input per participant under the pre-V24 rules. The network, the scripted
participants and the session rules are in nodebench/coinjoin.py; README
"CoinJoin masternode" has the setup.

mn-dkg-regtest, mn-recsig-regtest, mn-islock-regtest and mn-chainlock-regtest
cover metrics 14 to 17 for a masternode of a local network with quorums of five
members and threshold three. The network is in nodebench/mnnet.py, and the
script that takes the times inside Dash Core's functional framework is
scripts/masternode-timings.py; README "Quorum masternode" has the method.
"""

import os
import statistics
import time

from .. import coinjoin, mnnet
from .. import proc as procmod
from . import common, scenario

MN_DEFAULTS = {"dbcache": 300}
QUORUM = f"{mnnet.QUORUM_SIZE} members, threshold {mnnet.QUORUM_THRESHOLD}"
PHASE_ENDS = {
    "initialize": "it shows the session and is connected to every other member",
    "contribute": "it sent its contribution and has every member's",
    "complain": "it verified the contributions; no member has a complaint, so none is sent",
    "justify": "it is through the phase; without a complaint nobody has to justify anything",
    "commit": "it sent its premature commitment and has every member's",
    "finalize": "it has the final commitment, ready to be mined",
}
DKG_METRICS = {
    "dkg_round_s": f"One llmq_test DKG session ({QUORUM}): from the node under test having the block of the "
                   "initialize phase to it having the block with the final commitment. Each block is mined as soon as "
                   "every member finished the phase in the two quorum types that share these blocks. `reps` "
                   "rounds; median.",
} | {
    f"dkg_phase_{name}_ms": "From the node under test showing the block that starts the phase as its tip (by "
                            "`getblockcount`, without a pause between the calls) until, by its `quorum "
                            f"dkgstatus` (asked again 10 ms after each reply), {end} (information)."
    for name, end in PHASE_ENDS.items()
} | {
    f"dkg_phase_{name}_cpu_ms": f"User+sys CPU time of the node process over the span of dkg_phase_{name}_ms: all its "
                                "quorum types and the status polls (information)." for name in PHASE_ENDS
} | {
    "dkg_status_poll_cpu_ms": "CPU time the node needs for one status poll while no session runs (information).",
}
RECSIG_METRICS = {
    "recsig_ms": f"`quorum sign` for a fresh request on every member of an llmq_test quorum ({QUORUM}), the node under "
                 "test first: from sending it that request to its own ZMQ notice (rawrecoveredsig) of the recovered "
                 "signature. `reps` requests, one at a time; median.",
}
ISLOCK_METRICS = {
    "islock_ms": "From a P2P client sending the `tx` message to the node under test to that client receiving the "
                 f"`isdlock` for it from the node, llmq_test_instantsend quorums ({QUORUM}). `reps` independent "
                 "transactions, one at a time; median.",
}
CHAINLOCK_METRICS = {
    "chainlock_ms": "From a P2P client sending the node under test a full `block`, which no other node has, to that "
                    f"client receiving the `clsig` for it from the node, llmq_test quorums ({QUORUM}). `reps` blocks "
                    "without transactions, one at a time; median.",
}


def with_tail(metrics, name):
    unit = name.rsplit("_", 1)[1]
    return metrics | {f"{name.removesuffix('_' + unit)}_{q}_{unit}": f"{q} of the samples of {name} (information)."
                      for q in ("p95", "p99")}


def record_headline(r, name, samples, metrics):
    """The gated median of `samples`, and their p95 and p99 as information."""
    stem, unit = name.rsplit("_", 1)
    value = r.metric(name, samples, unit, target_2x=False, definition=metrics[name])
    for q in ("p95", "p99"):
        r.metric(f"{stem}_{q}_{unit}", samples, unit, statistic=q, gate=False, target_2x=False,
                 definition=metrics[f"{stem}_{q}_{unit}"])
    return value


def signing_scenario(measure, title, metrics, reps):
    """Register mn-<measure>-regtest, whose samples are the milliseconds of its one headline metric."""
    headline = f"{measure}_ms"
    metrics = with_tail(metrics, headline)

    @scenario(f"mn-{measure}-regtest", "masternode", title, metrics=metrics, defaults=MN_DEFAULTS | {"reps": reps},
              accepts=("par",), required={headline})
    def run(ctx):
        result = mnnet.run(ctx, measure)
        median = record_headline(ctx.result, headline, result["samples"], metrics)
        ctx.log(f"  median {median:.1f} ms over {len(result['samples'])} samples")

    return run


DKG_METRICS = with_tail(DKG_METRICS, "dkg_round_s")


@scenario("mn-dkg-regtest", "masternode", "DKG round time, and wall and CPU time per phase", metrics=DKG_METRICS,
          defaults=MN_DEFAULTS | {"reps": 10}, accepts=("par",), required={"dkg_round_s"})
def mn_dkg(ctx):
    r, result = ctx.result, mnnet.run(ctx, "dkg")
    rounds = result["samples"]
    median = record_headline(r, "dkg_round_s", [s["round_s"] for s in rounds], DKG_METRICS)
    for phase in mnnet.PHASES:
        for key, name in (("wall_ms", f"dkg_phase_{phase}_ms"), ("cpu_ms", f"dkg_phase_{phase}_cpu_ms")):
            r.metric(name, [s["phases"][phase][key] for s in rounds], "ms", gate=False, target_2x=False,
                     definition=DKG_METRICS[name])
    r.info("dkg_status_poll_cpu_ms", result["status_poll_cpu_ms"], "ms", DKG_METRICS["dkg_status_poll_cpu_ms"])
    ctx.log(f"  round median {median:.2f} s over {len(rounds)} rounds")


signing_scenario("recsig", "Recovered-signature latency", RECSIG_METRICS, 200)
signing_scenario("islock", "InstantSend lock latency", ISLOCK_METRICS, 200)
signing_scenario("chainlock", "ChainLock creation latency", CHAINLOCK_METRICS, 50)


COINJOIN_LATENCY_PARTICIPANTS = 3
COINJOIN_METRICS = {
    "coinjoin_round_s": f"One session of {COINJOIN_LATENCY_PARTICIPANTS} participants on the real clock: from the "
                        "first dsa sent to the last participant's dsc with MSG_SUCCESS. The session isn't full, so "
                        "it contains the protocol's 30 s queue timeout. `reps` rounds; median.",
    "coinjoin_serve_ms": "The same rounds without the queue wait: from the first ready dsq received to the last dsc "
                         "(information).",
    "coinjoin_join_ms": "Same rounds: from the first dsa sent to the last participant's dssu accepting it "
                        "(information).",
    "coinjoin_entries_ms": "Same rounds: from the first ready dsq received to the last participant's dsf "
                           "(information).",
    "coinjoin_signing_ms": "Same rounds: from the first dsf received to the last dsc (information).",
    "coinjoin_sessions_per_hour": "Sessions of regtest's pool maximum "
                                  f"({coinjoin.POOL_MAX_PARTICIPANTS} participants, so the queue is ready without the "
                                  "timeout), back to back: `sessions` over the time from the first dsa to the last "
                                  "dsc.",
    "coinjoin_cpu_ms_per_session": "User+sys CPU time of the node process over the back-to-back sessions, divided by "
                                   "their number.",
    "coinjoin_instructions_per_session": "Instructions of the node process, user and kernel, over the same sessions, "
                                         "divided by their number. A busy host hardly changes them (information). "
                                         "Absent when perf couldn't count.",
    "coinjoin_{user,sys}_instructions_per_session": "Its user and kernel parts (information).",
}


def check_mixed(net, mixes):
    """Every mixing transaction must be in the node's mempool. Returns for each mix how many of its collaterals are
    there too: the masternode charges some at random after a success."""
    pool = set(net.node.rpc.getrawmempool())
    lost = [m.txid for m in mixes if m.txid not in pool]
    if lost:
        raise coinjoin.SessionFailed(f"{len(lost)} of {len(mixes)} mixing transactions are not in the node's mempool, "
                                     f"first {lost[0][:16]}")
    return [sum(coinjoin.collateral_txid(c) in pool for c in m.clients) for m in mixes]


def cpu_seconds(node):
    p = procmod.read_proc(node.pid)
    return p["cpu_user_s"] + p["cpu_sys_s"]


def coinjoin_latency(ctx, net, mixes):
    """One Session per mix, each checked in the node's mempool before the next."""
    done = []
    with coinjoin.Link(net.node.cfg.p2pport, COINJOIN_LATENCY_PARTICIPANTS) as link:
        for mix in mixes:
            done.append(coinjoin.run_session(link, mix, net.masternode["pro_tx_hash"]))
            check_mixed(net, [mix])
            ctx.log(f"  round {len(done)}/{len(mixes)}: {done[-1].seconds('joining', 'done'):.3f} s, "
                    f"{done[-1].seconds('entered', 'done') * 1000:.1f} ms after the ready queue")
    return done


def coinjoin_saturation(net, mixes, perf_path):
    """(wall seconds, node CPU seconds, InstructionCount's result) of the full sessions `mixes`, back to back."""
    with coinjoin.Link(net.node.cfg.p2pport, coinjoin.POOL_MAX_PARTICIPANTS) as link:
        count = procmod.InstructionCount(net.node.pid, perf_path)
        try:
            count.start()
            cpu, start = cpu_seconds(net.node), time.monotonic()
            for mix in mixes:
                coinjoin.run_session(link, mix, net.masternode["pro_tx_hash"])
            wall, cpu = time.monotonic() - start, cpu_seconds(net.node) - cpu
        finally:
            count.stop()
            counted = count.result()
        return wall, cpu, counted


@scenario("mn-coinjoin-regtest", "masternode", "CoinJoin round latency, saturated session rate and CPU per session",
          metrics=COINJOIN_METRICS, defaults={"reps": 20, "sessions": 120, "dbcache": 300}, accepts=("par",),
          required={"coinjoin_round_s", "coinjoin_sessions_per_hour", "coinjoin_cpu_ms_per_session"})
def mn_coinjoin(ctx):
    a, r = ctx.args, ctx.result
    if a.reps < 1 or a.sessions < 1:
        raise SystemExit("mn-coinjoin-regtest needs at least one round (--reps) and one session (--sessions)")
    with coinjoin.network(ctx, dbcache_mib=a.dbcache, par=a.par or 0) as net:
        mixes = coinjoin.prepare_mixes(net, [COINJOIN_LATENCY_PARTICIPANTS] * a.reps +
                                       [coinjoin.POOL_MAX_PARTICIPANTS] * a.sessions)
        coinjoin.leave_dkg(net)
        ctx.log(f"  {sum(len(m.clients) for m in mixes)} participants funded and signed; measuring")
        common.barrier(ctx, "start")
        rounds = coinjoin_latency(ctx, net, mixes[:a.reps])
        wall, cpu, counted = coinjoin_saturation(net, mixes[a.reps:], os.path.join(ctx.run_dir, "perf-sessions.csv"))
        charged = check_mixed(net, mixes)
    for name, start, end, scale, unit in (("coinjoin_round_s", "joining", "done", 1, "s"),
                                          ("coinjoin_serve_ms", "entered", "done", 1000, "ms"),
                                          ("coinjoin_join_ms", "joining", "queued", 1000, "ms"),
                                          ("coinjoin_entries_ms", "entered", "signed", 1000, "ms"),
                                          ("coinjoin_signing_ms", "signed", "done", 1000, "ms")):
        r.metric(name, [s.seconds(start, end) * scale for s in rounds], unit, gate=name == "coinjoin_round_s",
                 target_2x=False, definition=COINJOIN_METRICS[name])
    r.metric("coinjoin_sessions_per_hour", [3600 * a.sessions / wall], "sessions/h", better="higher",
             target_2x=False, definition=COINJOIN_METRICS["coinjoin_sessions_per_hour"])
    r.metric("coinjoin_cpu_ms_per_session", [1000 * cpu / a.sessions], "ms", target_2x=False,
             definition=COINJOIN_METRICS["coinjoin_cpu_ms_per_session"])
    if "error" in counted:
        r.note(f"no instructions: {counted['error']}")
    else:
        r.metric("coinjoin_instructions_per_session", [(counted["user"] + counted["sys"]) / a.sessions], "instructions",
                 gate=False, target_2x=False, definition=COINJOIN_METRICS["coinjoin_instructions_per_session"])
        for part in ("user", "sys"):
            r.info(f"coinjoin_{part}_instructions_per_session", counted[part] / a.sessions, "instructions",
                   f"The {part} part of coinjoin_instructions_per_session.")
    r.info("coinjoin_collaterals_charged", sum(charged), "txs", "Collaterals the masternode charged at random after "
                                                                "a success (Core's ChargeRandomFees); not a failure.")
    r.info("coinjoin_sessions_charged", sum(map(bool, charged)), "sessions",
           f"Of {len(mixes)} completed sessions, those with a collateral charged. Core's rule gives 11 of 100.")
    ctx.log(f"  round median {statistics.median(s.seconds('joining', 'done') for s in rounds):.2f} s; "
            f"{a.sessions} full sessions in {wall:.1f} s, {1000 * cpu / a.sessions:.1f} ms CPU each")
