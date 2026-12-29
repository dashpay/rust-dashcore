# BL-875 evo images

One stock-regtest Dash Core v24.0.0 history with a masternode set, cut into the O2b-5 schedules S5a, S5, S4, S3
and S3is. Each cut is a prefix of the same block stream plus its own sporks and keys.

```
contrib/node/evo-images/record.sh <dash-checkout> <bin-dir> <work-dir> [--dev] [--replay-only]
contrib/node/evo-images/record.sh --selftest
```

| File | What it does |
|---|---|
| `record.sh` | Checks the pinned `dashd` and tag, extracts the tag's `test/`, builds `testkit-keys`, records, replay-verifies, and (without `--dev`) stores |
| `record_evo_images.py` | The `DashTestFramework` subclass: `--phase record` (the schedule) and `--phase replay` (§4.2) |
| `cuts.toml` | Every cut height, window, unlock height and index, the V24 schedule and the key-seed label |
| `checks.py` | The C-checks; `--selftest` runs each one on an input that must fail it |
| `argv.py` | Per-start args from `debug.log`, their CHAIN/HARNESS classes and the refused prefixes |
| `keys.py` | ECDSA keys from the seed, and the `testkit-keys bls-derive` wrapper |
| `manifest.py` | `recording.json` and `manifest.json`, block framing and hashes |
| `store.sh` | Refuses dev, dirty or failed runs, checks every hash, replaces `test-vectors/evo-v24` in one step |
| `driver.py` | The chain driver (BL875-Q): every block is mined through it |

The output (`<work-dir>/out`) has the stored layout: `rec-1/{recording.json,blocks.dat.zst}` and
`<cut>/{manifest.json,keys.json}`. `dash-testkit/tests/evo_images.rs` checks the stored images without dashd;
`EVO_V24_DIR=<work-dir>/out EVO_V24_ALLOW_DEV=1` points it at a dev recording.

## Recorder state that block replay does not rebuild (plan §9 Q-2)

"Carried" means the committed image holds it and the replay check fails if it is missing; "not read" means no
O2b-5 session reads it, so the image does not carry it. The driver's rows come from `NONREPLAY-DRIVER.md`.

| State (where in the recording) | Rebuilt by replaying blocks 1..T? | Disposition | Replay-side check |
|---|---|---|---|
| ChainLock for T (the CLSIG travels only over P2P; a replayed node does not set its best ChainLock from the CbTx) | No | **Carried**: `final_state.chainlock` holds height, block hash and signature (§10, OD-CP-302) | C20: present, for T's hash, and `verifychainlock` accepts it on the replay node |
| ChainLock DB rows for heights below T | No | **Not read**: a session needs only the best CbTx CL (C17, in the blocks) and the CL for T | — |
| InstantSend lock rows | No | **Not read, and none exist**: SPORK_2 is off during the whole recording; S3is turns it on only in its image sporks | C16 (SPORK_2 only on S3is) |
| Image sporks (SPORK_19 on every cut, SPORK_2 on S3is) | No (spork messages) | **Carried** as `image_sporks`, applied with the harness spork key before the restart | C16 after the restart; C20 compares `spork show` with `final_state.sporks`, the image's expected set |
| Member secret key shares of every quorum (each masternode's DKG data: `quorum info <t> <h> true` `secretKeyShare`) | No. They come from DKG messages over P2P, and the replay node is not a member | **Carried** as each quorum's threshold sk in `keys.json` `quorums[].sk`, recovered from the shares at capture with the sk·G = pk check. The individual member shares are **not read**: the session signs with the quorum sk, and members' `membersSig` with the operator sks in `mns` | Q5 on the replay node: every quorum of the §8.4 set has an sk, its sk·G equals the replay node's `quorum info` pk. Q6: every quorum the replay node can select for signing at T is in the set |
| Verification vectors and member public key shares (`pubKeyShare` in `quorum info`) | No (a commitment holds only the vvec hash) | **Not read** | none; the replay node's `quorum info` shows no `pubKeyShare` |
| DKG session state (phases, contributions, complaints, premature commitments), including a cycle in progress at T | No | **Not read**: commitments for windows after T come from the session's own builder | none |
| Mineable commitment pool (node0's commitments received by QFCOMMIT) | No | **Not carried, and empty at every T**: the driver mines each final commitment in the first block that can hold it, and capture requires that no required session has a final commitment that is not mined by T and that node0 offers no non-null commitment for T + 1 | Q7 (recording side at capture, and on the replay node) |
| node0's mempool: the masternodes' further MNHF bit-13 signals (released: only the first, in block 650; the rest held at a −0.1 DASH modified fee) | No | **Not read**: no session reads the recorder's mempool, and after block 650 they can never be mined. They stay in node0's mempool at every cut and survive the 749 and 795 restarts through `mempool.dat` | C12 (block 650 holds the only MNHF tx in 1..T) |
| Quorum snapshots, member lists, mined-commitment index, `quorum list` | Yes (computed again for every connected block) | Rebuilt | Q1–Q3 on the replay node; C20 compares `quorum list` and CbTx `merkleRootQuorums` |
| Deterministic masternode list, credit pool, EHF signals and deployment states | Yes | Rebuilt | C20 compares the `protx list` digests, `getcreditpoolinfo`, `getdeploymentinfo`, the MNHF signal txs and CbTx `merkleRootMNList` |
| Recorder-only sporks SPORK_17 / SPORK_21 | No (spork messages) | **Not read**: they only switch masternode DKG participation on. Listed in `recording.json` `recorder_sporks`, never in `image_sporks` | C16: every spork not in `image_sporks` is at its default after the replay |
| Recovered signatures (ChainLocks, the MNHF signal, asset unlocks) | No | **Not read**: each one a session needs is in a block (CbTx CL, the MNHF tx, the unlock's `quorumSig`) or is the carried CLSIG for T | C17, C12, C11 |
| The wallet (node0's coins, change, imported external collateral keys) | No | **Not read**: sessions import `keys.json` (`mns`, `pool`, `credit`), never the recorder's wallet | C10 (pool WIFs give their outputs' addresses on the replay node) |

## Notes

- The C-checks are plan §4.3 C1–C21 plus §11's: C22 (the `era` object, reproduced by the replay), C23
  (`session_args`/`image_args` contents and `spork_address`), C24 (the S3/S3is/S4 tip margin) and C25 (R8 per cut from
  the recorded unlock heights). Every manifest lists each check with `where` = REC or VER, plus the driver's Q checks
  from the capture (REC) and from the replay node (VER).
- `era.dip3_enforcement` (plan §11, OD-CP-305) is DIP3 enforcement, 500 on regtest, not DIP3 activation (432). Core
  has no RPC for `DIP0003EnforcementHeight`, so it comes from node0's one debug.log line `DIP3 is enforced now.
  nHeight=<h>` (`evo/deterministicmns.cpp:778`). C22 requires the replay node's log to give the same height.
- testdummy (plan §11, OD-CP-304): with `-vbparams=testdummy:-2:…` it is NEVER_ACTIVE, and `getdeploymentinfo`
  leaves it out (`rpc/blockchain.cpp:1464`). C4 requires it absent, no block with bit 28 and no `llmq_test_v17`
  quorum; `expect.deployments.testdummy` is `"never_active"`.
- `final_state.sporks` is the image's expected spork set, the spork defaults with `image_sporks` applied, not a
  reading from node0 at T (node0 also has the recorder-only sporks, listed in `recording.json` `recorder_sporks`).
  `final_state.mnhf_signals` maps each block height with an MNHF signal tx to that block's signals (`height`, `txid`,
  `bit`, `quorum_hash`); C20 compares it with the replay node's blocks.
- `expect.credit_pool_balance` and the amounts in `final_state.credit_pool` (`getcreditpoolinfo` at T: `balance`,
  `currentlimit`, `window.balance`, `window.unlocked`) are in DASH, as JSON numbers with 8 decimals. A reader converts them to duffs by rounding, never
  truncating: `round(value * 100000000)`.
- Settings-file args: v24.0.0 also logs settings.json entries as `Setting file arg: <key> = <json>`
  (`util/system.cpp:1075`). `recording.json` `argv` lists each start's config-file and command-line args under `args`
  and its settings-file args under `settings_file`, as `-<key>=<json>`. Only `wallet` (the framework's
  `createwallet(load_on_startup=True)`) and `_warning_` (the comment Core writes into every settings.json,
  `util/settings.cpp:133-136`, and ignores on read, `util/system.cpp:477-481`) may come from settings.json; any other
  key fails the start and C3.
- C21 compares the recorded `core.tag_commit` and `core.dashd_sha256` with cuts.toml and with `git rev-parse` of the
  tag in the Core checkout and a fresh sha256 of the dashd binary.
- `keys.json` amounts: `pool[].value` is in DASH, as `sendmany` takes it; `credit[].amount` is in duffs, as the asset
  lock and unlock payloads carry it. `credit` holds the locks (`role: "lock"`) and the unlocks (`role: "unlock"`,
  with their `index`).
- Registration (plan §11, OD-CP-303): the 13 ProRegTx are mined in 433 and MN1's ProUpServTx in 434; block 432
  (DIP0003Height) holds none. On its first restart past 432, v24.0.0's masternode-list diff repair assumes an empty
  list at DIP0003Height when no snapshot was written there (`evo/deterministicmns.cpp:1251-1255`), so a chain with
  registrations in 432 refuses to restart (`bad-protx-hash … full reindex required`).
- Restarts (node0 at tips 749 and 795): a restarted node forgets its best ChainLock and its peers do not announce it
  again. Before each restart the recorder waits for the tip's ChainLock, and after reconnecting the masternodes it
  gives node0 that CLSIG back with `submitchainlock`, so the driver's ChainLock wait before the next block passes.
- Replay node (plan §4.2, §11 OD-CP-306): a fresh datadir imports `-loadblock` files before it activates genesis, and
  regtest's default `-checkblockindex` then aborts on block 1's header (`validation.cpp:5638`). The replay starts the
  fresh node once with the same args and no `-loadblock`, stops it, then starts it with `-loadblock`. It also gets
  `-nobind`, a harness arg: the framework's dash.conf binds 127.0.0.1, which dashd refuses with `-listen=0`
  (`init.cpp:1286-1288`). C23 refuses any harness arg in `session_args` and `image_args`.
- `session_args` is `-regtest`, the image args and `-checklevel=4`. No cut carries `-blockversion`: node0 mines
  750–795 with it, and every cut's T is after the restart without it.
- Key material: operator sks reach `dashd` as `-masternodeblsprivkey` (Core logs it as `****`) and `protx` RPCs run
  under the driver's `quiet_rpc_log()`. The seed reaches `testkit-keys` as a 0600 file path, never on its argv.
