# LK1b release-node InstantSend conflict recordings

Release dashd v24.0.6: `/work/home/agent/.rust-dashcore-test/dashcore-24.0.6/bin/dashd`.
Binary SHA256: `9fa749c4102e8e443a691eb0a2bb5175183345ad897b845795f0a0553367e1a2`.
Acquired with `DASHVERSION=24.0.6 python3 -I contrib/setup-dashd.py`. `getnetworkinfo`
reports `/Dash Core:24.0.6/` (240006).

The functional framework is Core tag v24.0.6, commit
`9d6000ea41949e24b3b2808d0b1a784a0e6caf4f`. The source builder subclasses
`LLMQ_IS_CL_Conflicts` from that tag's `test/functional/feature_llmq_is_cl_conflicts.py`,
keeping its `set_test_params`: `set_dash_test_params(5, 4)`, five nodes of which node 0, the
controller, is the only non-masternode, and the other four are masternodes;
`set_dash_llmq_test_params(4, 4)` (`-llmqtestparams=4:4`, `-llmqtestinstantsendparams=4:4`,
`-llmqtestplatformparams=4:4`) and v20/mn_rr delayed to height 2000. It runs that test's own
start: SPORK_17 on, `mine_cycle_quorum()`, one block, a ChainLock on all nodes. The framework
enables SPORK_2 and SPORK_19 in `setup_network`. The recorder
(`contrib/node/lk1b-transcripts/capture.py`) imports GV1b's recorder
(`contrib/node/gv1b-transcripts/capture.py`) and through it P2A's node, transport and
framing helpers. It adapts GV1b's inline `network_worker` setup, which GV1b does not expose
as functions: the `set_test_params` override, the spork wire adapter (a P2A peer sending
`getsporks`), the port-seed probe loop, the `framework.ini` text and the
`network_dir`/argv/env setup.

Each observer is a fresh, wallet-disabled release node started at P2A's `SIM_START`
(`-mocktime=1700000000`, the `mocktime` record), as GV1b's observers are. It replays the
first N blocks of `bootstrap.json.gz` by `submitblock` (the source started at the same
`SIM_START`; the replayed block times are 1 to 82 s after it), then `setmocktime`
moves the clock to the source's final mock time `1700000117` (the `time` record), all before
its transcript's first input.

## Reproduction

Run from this repository. git, uv and a C compiler (for `dash-hash`) are needed; no Core build.

```sh
DASHVERSION=24.0.6 python3 -I contrib/setup-dashd.py
install -d -m 700 /work/scratch/lk1b-captures /work/scratch/lk1b-captures/core
git -C /path/to/dash archive v24.0.6 test | tar -x -C /work/scratch/lk1b-captures/core
uv venv --python 3.12.15 /work/scratch/lk1b-captures/venv
uv pip install --python /work/scratch/lk1b-captures/venv/bin/python3 annotated-types==0.8.0 cytoolz==1.2.0 dash-hash==1.5.1 eth-hash==0.8.0 eth-typing==6.0.0 eth-utils==6.0.0 py-ecc==8.0.0 pydantic==2.14.3 pydantic-core==2.50.4 toolz==1.2.0 typing-extensions==4.16.0 typing-inspection==0.4.5
/work/scratch/lk1b-captures/venv/bin/python3 -I contrib/node/lk1b-transcripts/capture.py --build-source /work/scratch/lk1b-captures/core
/work/scratch/lk1b-captures/venv/bin/python3 -I contrib/node/lk1b-transcripts/capture.py --check
/work/scratch/lk1b-captures/venv/bin/python3 -I contrib/node/lk1b-transcripts/capture.py --selftest
```

`/path/to/dash` is a clone of `https://github.com/dashpay/dash` with the v24.0.6 tag. Without
`--build-source`, the default run re-records IS1–IS4 and IS3b from the stored
`bootstrap.json.gz` and refreshes the artifact table below; naming rows (for example
`capture.py IS3b`) re-records only those. All five rows were last recorded together by the
default run. A new source build changes keys, transactions and hashes
and must regenerate every row; `--check` always uses the frozen bootstrap. The framework uses
`--randomseed=2406` and a probed port seed below 32768. All datadirs are mode 0700 below
`/work/scratch/lk1b-captures/`; observers stop in `finally` and delete their own datadirs,
and the framework cleans up its network after success.

## Source inputs and what the bootstrap holds

The bootstrap (gzip mtime 0) holds the source's main-chain blocks 1–239 as hex, the
source's final mock time, three signed spork messages, two rows of conflict inputs and
source metadata (`getnetworkinfo`, the chain arguments, Core tag and commit, `quorum list`).
It holds wire messages, node answers and public values only. Secret keys, operator keys and
quorum key shares stay in the framework process.

- **Sporks.** A P2A wire peer sends `getsporks` to the controller and keeps every `spork`
  reply unchanged (SPORK_2, SPORK_17, SPORK_19, signed with Core's regtest test spork key).
- **Row `conflict` (IS1, IS2, IS3, IS3b), parent height 237.** Two raw transactions from
  `create_raw_tx` spend the same coin. The locked one is sent to the source and locked by the
  network (`wait_for_instantlock`); its `isdlock` is the source's `getislocks` hex. The rival
  is mined into block 238 by `create_block_with_mnpayments`, which the source never sees.
  The `clsig` for that block is Core's `create_chainlock(238, block)`: `quorum sign` through
  the `llmq_test` ChainLock quorum and `quorum getrecsig`. The source then mines its own 238
  (with the locked transaction) and 239; it cannot lock 238 (the request id is taken), so it
  locks 239.
- **Row `payee` (IS4), parent height 239.** The same construction on block 239. The built
  block 240's masternode payee output gets a fresh wallet script with the same amount, then
  the merkle root and proof of work are recomputed with Core's Python block codec. Its
  `clsig` is signed for height 240 and this block hash as above.

## Record grammar

GV1b's grammar (`dashd-governance/tests/fixtures/dashd-v24.0.0/PROVENANCE.md`) with these
additions, and one changed meaning:

```text
bootstrap N
restart [-NAME=HEX ...]
check is JSON
ibd 0|1
```

`bootstrap N` (after `mocktime`, before `ibd`): the observer replayed blocks 1..N of
`bootstrap.json.gz` by `submitblock`, each answered `null`. `time 1700000117` follows: the
clock moved by `setmocktime` after the replay.

`ibd 0|1` is no longer always `ibd 0` at start. The first `ibd` is the observer's
`getblockchaininfo.initialblockdownload` after the replay and before `setmocktime`. It is
`ibd 1` only in IS3, induced by starting the observer with `-minimumchainwork=` and 64 `f`s
(in the `# args` comment), work the chain never reaches; the other rows start at `ibd 0`.
IS3b writes a second `ibd` after its `restart`, read after `setmocktime`; it is `ibd 1`,
induced by the same argument on the `restart` line. No row changes the clock again, except that IS3b sets
the same time after its restart.

`restart -NAME=HEX ...` (IS3b only): every peer is closed, the node is stopped cleanly
(`stop`) and restarted on the same datadir with its original arguments and startup mock time
plus the listed arguments, so it comes back at `-mocktime=1700000000`. GV1b's argument-free
`restart` is the same with nothing added. Mempool persistence is left at its default, so the
stopped node's mempool is reloaded. The recorder waits until RPC answers and
`getmempoolinfo.loaded` is true, as Core's `test_node.py` does after warmup. Then it writes
`time 1700000117` (`setmocktime` back to the row clock, as GV1b does after its own restart),
`ibd 0|1` (`initialblockdownload`) and a `check rpc` of `spork show`. No peer is reconnected,
and logs up to the stop are written before the `restart` line. A stop that does not exit
with status 0 fails the recording.

`check is` is an observation taken after each step, once the validation queue is drained
(`syncwithvalidationinterfacequeue`) and the peer is settled. It has exactly these keys:

- `label`: `start`, `tx`, `isdlock`, then `restart` for IS3b, `headers` and `clsig` for IS2 and
  IS4, then `block`;
- `txs`: for the locked and the rival txid, `getrawtransaction <txid> true`'s `instantlock`
  and `instantlock_internal`, or `{"error": {code, message}}`;
- `islocks`: unmodified `getislocks [locked, rival]` (`"None"` for no stored lock);
- `blocks`: for the parent and the row block, `getblock <hash> 1`'s `chainlock`, or the error;
- `best`: `hash` and `height` of the active tip; `ibd`: `initialblockdownload`;
- `tips`: unmodified `getchaintips`; `mempool`: sorted `getrawmempool`;
- `bestchainlock`: unmodified `getbestchainlock`, or the error.

IS3b's `restart` checkpoint records restart behaviour as well as the state the conflicting
block meets. Slice C compares its preconditions only: `ibd`, `islocks`, `best` and `tips`,
and the `check rpc` of `spork show` after the `restart` line. It must not compare `mempool`
or `txs` at the `restart` label: those show the release node's mempool reload, not the IS
rule.

The block verdict is GV1b's `submitblock` record followed by `check rpc` for `submitblock`
and for `getblock <hash> 1`. Each row's deliveries, in order:

- IS1, IS3: `spork` ×3, `mnsync next` ×2, `tx`, `inv`/`isdlock`, `submitblock`;
- IS2, IS4: the same, then `headers` (the row block's header), `inv`/`clsig`, `submitblock`;
- IS3b: as IS1, with `restart -minimumchainwork=` and 64 `f`s between the `isdlock` checkpoint
  and `submitblock`.

`isdlock` and `clsig` are announced by `inv` (types 31 and 29); the payload is sent after the
node's `getdata`, or unsolicited if it does not ask within ten settles (IS3 only). `tx` is
sent unsolicited. The recorder waits up to 30 s for `instantlock_internal` after `isdlock`
(required outside IBD) and for `getbestchainlock` to name the row block after `clsig`.

Logs use a fixed substring filter (`LOG_KEEP` in the recorder) and are appended at shutdown
in original order. A log line whose text after the wall timestamp repeats an earlier kept
line is kept once: ChainLock enforcement retries a locked block every 5 s of wall time
(`chainlock/handler.cpp:62-71`), re-reset by `EnforceBlock` (`validation.cpp:4105-4108`),
so the number of repeats depends on wall time. The same retry leaves a gap in IS4:
`EnforceBlock` resets the refused block's failure flags (`validation.cpp:4106-4107`) and
releases `cs_main` before `ActivateBestChain` marks it invalid again, so a `getchaintips`
taken inside that gap does not report block 240 as `invalid`.

`--selftest` requires the fixture set to be exactly IS1, IS2, IS3, IS3b and IS4. It parses each
with GV1b's parser plus the three records above, keeping every record in file order, and
validates the `check is` schema. It checks each row's full interleaved order of `bootstrap`,
inputs (`tx`, `isdlock`, `restart`, `headers`, `clsig`, `submitblock`) and `check is` labels,
then its IBD state per checkpoint, its block verdict and its lock outcome: IS1 keeps the lock
(stored, `instantlock_internal: true`) and the old tip; IS2 connects the block, `getislocks`
has no lock and the locked tx is gone (`-5`); IS3 has no stored lock and no
`instantlock_internal` at any checkpoint; IS3b connects the block with the lock stored at
`restart` and still in `getislocks` after the block, the locked tx gone; IS4 keeps the old tip,
`getislocks` has no lock and the locked tx reports `instantlock_internal: false`. It runs 17
malformed-record controls, 8 contract controls, each required to fail on its named
assertion (order: IS3b without its `bootstrap` or `restart` line, IS3b with its `tx`
checkpoint moved after the `isdlock` delivery, IS3b judged as IS3, IS1 judged as IS2; IBD
state: IS3b with `ibd` false at `block`; block verdict: IS1 with `null`; lock outcome: IS2
with IS1's final `islocks`), and unit checks of hashing, inventory encoding and
normalization.

## What `--check` masks

`--check` re-records IS1–IS4 and IS3b from the frozen bootstrap and compares each with GV1b's
`normalize`, which masks only: the runtime listener ports in the `# args` comment, the
observer's outgoing `version` nonce and MNAUTH challenge, ordinary `ping` nonces, log wall
timestamps, and `verificationprogress`. Mock time, heights, hashes, payloads, lock flags,
tips, mempools, verdicts, restart arguments and log text are compared unmasked; IS3b adds
no mask. Two consecutive `--check` runs matched all five rows.

## The rule and the IS4 order

v24.0.6 `src/validation.cpp:2827-2847`, inside `Chainstate::ConnectBlock`: outside IBD
(`:2829`), for each transaction with lock inputs, a conflicting stored lock
(`ConflictingISLockIfAny`, `evo/chainhelper.cpp:85-91`, a lookup by input in the IS DB,
`instantsend/instantsend.cpp:464-481`) either is removed when the block is ChainLocked
(`:2836-2838`, `RemoveConflictingISLockByTx`, `evo/chainhelper.cpp:111-117`, then
`CInstantSendManager::RemoveConflictingLock`, `instantsend/instantsend.cpp:378-389`) or
fails the block with `conflict-tx-lock` (`:2842-2843`).

IS4 order: `ProcessSpecialTxsInBlock` runs first (`validation.cpp:2691-2697`), then the IS
check (`:2829-2847`), then `IsBlockValueValid`/`bad-cb-amount` (`:2874-2878`), then
`IsBlockPayeeValid`/`bad-cb-payee` (`:2888-2893`). So for a ChainLocked conflicting block
with a wrong masternode payee, the lock is removed from the IS DB before the payee check
refuses the block. Nothing restores it when `ConnectBlock` returns false.

## What dashd answered

- **IS1** (`IS1.txt`): lock verified; `submitblock` → `conflict-tx-lock`; the block is an
  `invalid` tip, the tip stays at 237, the locked tx keeps `instantlock_internal: true` and
  stays in the mempool.
- **IS2** (`IS2.txt`): lock verified; the header is `headers-only`; the CLSIG becomes the best
  ChainLock before the body arrives; `submitblock` → `null`; block 238 is the active,
  ChainLocked tip; `getislocks` no longer has the lock; the locked tx is gone (`-5`); the
  rival reports `instantlock: true`, `instantlock_internal: false`. Logs show the
  `overrides islock` line and `RemoveConflictingLock`.
- **IS3, IBD drops the relayed tx** (`IS3.txt`): the observer is in IBD from replay to the end (`-minimumchainwork` above
  the chain's work; clock and blocks as IS1). It drops the unsolicited `tx`
  (`net_processing.cpp:4880-4883`) and does not request the `isdlock` inv
  (`net_processing.cpp:4592-4594`). The unsolicited `isdlock` is received and processed, but
  with no transaction it is parked as a pending no-tx lock (`instantsend/net_instantsend.cpp:
  401-402`) and never written to the IS DB, so `getislocks` and `getrawtransaction` show no
  lock at any step. `submitblock` → `null`; block 238 connects. IS3 does not exercise the IBD
  skip at `validation.cpp:2829`: no lock exists when the conflicting block arrives, so the
  same lookup outside IBD would also find nothing. IS3b does.
- **IS3b, IBD skips the conflict check** (`IS3b.txt`): outside IBD, the lock is verified and
  stored as in IS1. After a clean stop and a restart with `-minimumchainwork=` and 64 `f`s,
  the node answers `initialblockdownload: true`. The sporks are reloaded, `getislocks` still has the lock,
  and the locked tx is back in the mempool with `instantlock: true` and
  `instantlock_internal: true`. While still in IBD, `submitblock` (no CLSIG) → `null`;
  block 238 becomes the active tip with `chainlock: false`. The locked tx leaves the mempool
  (`-5`), the rival reports `instantlock: false` and `instantlock_internal: false`, and
  `getislocks` still has the unremoved lock. No `ConnectBlock(DASH)` line is logged.
- **IS4** (`IS4.txt`): lock verified; CLSIG for block 240 is the best ChainLock;
  `submitblock` → `bad-cb-payee`; block 240 is an `invalid` tip, the tip stays at 239, and
  `getblock` still reports it ChainLocked. The lock removal stands: `getislocks` has no lock
  and the locked tx, still in the mempool, reports `instantlock: false`,
  `instantlock_internal: false`. Logs show `overrides islock`, `RemoveConflictingLock`, then
  `couldn't find masternode or superblock payments`.

## Artifacts

| File | Bytes | SHA256 |
|---|---:|---|
| `IS1.txt` | 16314 | `118e2750b68cb6d6a8df973cfb9b8cf5aa062e60b635aab455550952fae94b1a` |
| `IS2.txt` | 22038 | `348b71edcb9cc747ef8376ebf6e1fff1bdb0da56368b382dc1795ab3b5417142` |
| `IS3.txt` | 13401 | `1005e54118f1cc4ce97f91136b33452f69be814e83e7c2c5d78b4d84fac9d17d` |
| `IS3b.txt` | 17701 | `8be1979cba1142a39ac32eac12e6a0b9c04433ad7aff1f7ea6434180ce29e7e2` |
| `IS4.txt` | 23106 | `78f185ad81b7a2143f89c6e2f4246bbfbbce709ae503e63cf70a1b5b92e594b0` |
| `bootstrap.json.gz` | 34307 | `5dd668f8e432deed64912ed438946def773d96b3792af23dbea10090e289c6c5` |
