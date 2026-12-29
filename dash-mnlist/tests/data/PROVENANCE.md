# Provenance of the `dash-mnlist` regtest captures

`sb11-regtest-v24.0.captures.json.gz` holds a Dash Core regtest masternode network's own replies:
headers, `mnlistdiff` and `qrinfo` payloads, the `clsig` and `isdlock` messages Core relayed, Core's
verdict on each lock, and `quorum info` (members included) of every quorum. Nothing in it is computed
by this repository; every payload is the exact wire bytes Core sent to a raw P2P peer.

| | |
|---|---|
| Producer | `dashd` of `dashcore-24.0.0-rc.3-x86_64-linux-gnu.tar.gz`, `Dash Core version v24.0.0-rc.3`, fetched by `DASHVERSION=24.0.0-rc.3 python3 contrib/setup-dashd.py` |
| Binary sha256 | `e204e3163185b1bffcd3bf3532c0957d8cc11019eaf8f3dbc3b2fc82a7ab5bb4` (`bin/dashd`) |
| Harness | `contrib/node/sb11-captures/capture_sb11.py`, a `DashTestFramework` functional test copied into the exported `test/functional/` of Dash Core tag `v24.0.0-rc.3` next to `contrib/node/lq3a-captures/capture_lq3a.py` (whose observers and P2P message capture it reuses) |
| Command | `contrib/node/sb11-captures/run.sh ~/workspace/dash v24.0.0-rc.3 ~/.rust-dashcore-test/dashcore-24.0.0-rc.3/bin /work/scratch/sb11/capture dash-mnlist/tests/data/sb11-regtest-v24.0.captures.json.gz` |
| Captured | 2026-10-22T09:15:23Z (`provenance.captured_utc`) |
| Chain arguments | `-vbparams=testdummy:999999999999:999999999999 -llmqtestparams=4:3 -llmqtestinstantsendparams=4:3 -llmqtestplatformparams=4:3 -watchquorums=1 -dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@100` (`provenance.chain_args`, from which the tests build their chain parameters) |
| File sha256 | `4c7e694a3457204c7fb585850d144c20c95e68089b7eae43133b6b98941e6425` |

## The chain

Nine nodes (node0 and eight masternodes), the basic BLS scheme, V20 and MN_RR at height 100, tip 311:

- two `llmq_test` (100) quorums, regtest's ChainLock type, then a ChainLocked block;
- rotation cycle F (264) of `llmq_test_dip0024` (103), regtest's DIP0024 InstantSend type, and lock A;
- rotation cycle C = F + 24 (288), with lock B signed at C's first block (by F's quorum) and lock D after
  C's quorums are eligible;
- three ChainLocked blocks; the best ChainLock is at 311.

## Fields

- `block_hashes`, `headers`: every header from genesis to the tip (`getblockheader <hash> false`).
- `diffs.step`: `getmnlistd(h - 1, h)` for every h in 1..=311 (the diff to 1 is pre-DIP3: Core sends a
  null block hash and no CbTx).
- `diffs.from_genesis`: `getmnlistd(null, h)` for the tip, every cycle base and every quorum's work
  block (21).
- `qrinfos`: `getqrinfo` at the tip and at each lock's signing tip, with no base and with a base hash
  (8, all asked with `extraShare` set, field `extra_share`).
- `messages`: the 8 `isdlock` / `clsig` payloads by inv hash, each with `core_verify` (Core's
  `verifyislock` / `verifychainlock`). `fields` is a debugging copy of the lock's ids and is not read.
- `quorums`, `quorum_list`: `quorum list` and `quorum info <type> <hash>` per type.
- `provenance`: the binary, the arguments, the deployments (`getblockchaininfo`), the cycles, the locks
  and the best ChainLock.

## Regenerating

Keys, txids and timestamps differ between runs, so a regenerated file differs byte-wise. The tests
read heights and verdicts from the file, except the constants in `src/tests/regtest.rs` (`FIRST`,
the height of the diff from genesis the step diffs continue from) and the floor heights of the
anchored tests, which follow from the chain arguments and the harness's mining schedule.

# `sb11-regtest-transitions-v24.0.captures.json.gz`

A second Dash Core regtest network, across the CbTx version 1 → 2 quorum-root transition (DIP0008)
and then V19 (the basic BLS scheme): headers, `mnlistdiff` payloads, the best ChainLock at five
points with Core's verdict, and `quorum info` of every quorum. As above, nothing in it is computed by
this repository; every payload is the exact wire bytes Core sent to a raw P2P peer, or Core's RPC
answer.

| | |
|---|---|
| Producer | the same `dashd` (`Dash Core version v24.0.0-rc.3`) |
| Binary sha256 | `e204e3163185b1bffcd3bf3532c0957d8cc11019eaf8f3dbc3b2fc82a7ab5bb4` (`bin/dashd`) |
| Harness | `contrib/node/sb11-captures/capture_sb11_transitions.py` (after Core's `feature_dip4_coinbasemerkleroots.py`), run by `run.sh` with `SB11_SCRIPT` set |
| Command | `SB11_SCRIPT=capture_sb11_transitions.py LQ3A_PORTSEED=2413 contrib/node/sb11-captures/run.sh ~/workspace/dash v24.0.0-rc.3 ~/.rust-dashcore-test/dashcore-24.0.0-rc.3/bin /work/scratch/sb11/capture-trans dash-mnlist/tests/data/sb11-regtest-transitions-v24.0.captures.json.gz` |
| Captured | 2026-10-22T14:01:36Z (`provenance.captured_utc`) |
| Chain arguments | `-testactivationheight=v19@340 -testactivationheight=dip0008@300 -testactivationheight=dip0024@900 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@900 -testactivationheight=mn_rr@900` (`provenance.chain_args`; the nodes also ran with `-deprecatedrpc=legacy_mn`, which lets the framework register masternodes with legacy BLS keys before V19 and is not a chain parameter) |
| File sha256 | `a626c63e2e7dbc178a9bb71b0724a65d13f2f76d6d44bf5ded96b07a2ebabcbc` |

## The chain

Four nodes (node0 and three masternodes), `llmq_test` size 3, threshold 2; no rotation (DIP0024 at
900), V20 at 900, tip 340:

- two `llmq_test` (100) quorums at 144 and 168, mined at 155 and 179 under CbTx version 1
  (`provenance.early_quorums`);
- ChainLocks "before" at 299 (CbTx version 1), "first rooted" at 300 (DIP0008, the first version-2
  CbTx), "later rooted" at 301, the active set still the two early quorums;
- a third quorum at 312, mined at 323 under version 2 and the legacy scheme
  (`provenance.late_quorum`), and the ChainLock "after" at 332;
- V19 at 340 and the ChainLock "after v19" at 340.

## Fields

- `block_hashes`, `headers`: every header from genesis to the tip.
- `diffs.step`: `getmnlistd(h - 1, h)` for every h in 1..=340.
- `diffs.from_genesis`: `getmnlistd(null, h)` for every quorum's work block (136, 160, 304), the
  blocks before DIP0008 and V19 (299, 339), DIP0008's first block (300) and the tip (340).
- `chainlocks`: `getbestchainlock` at each point (its `hex` is the `clsig` payload), Core's
  `verifychainlock` (`core_verify`, all true) and `quorum list` of `llmq_test` (`active`).
- `quorums`, `quorum_list`: `quorum list` and `quorum info <type> <hash>` per type, with
  `minedHeight`.
- `provenance`: the binary, the arguments, the deployments (`getdeploymentinfo`), `dip8_height`,
  `v19_height` and the quorums.

Regenerating gives a byte-wise different file for the same reasons; `src/tests/transitions.rs`
reads the heights from `provenance`, except the work and base blocks of the three quorums, which
follow from the harness's mining schedule.

# sb11-testnet-v24.0.captures.json.gz

A private Dash Core testnet node's own replies to a raw P2P peer, and its RPC answers. The node
served a reflink copy of a synced testnet datadir (manager ruling Q1 (a)) with no outbound
networking: `-testnet -connect=0 -dnsseed=0 -listen=1 -bind=127.0.0.1 -port=19511 -listenonion=0
-upnp=0 -natpmp=0 -discover=0` (`provenance.connections` is 0 after the harness disconnected).

| | |
|---|---|
| Producer | `dashd` (`Dash Core version v24.0.0-rc.3`, subversion `/Dash Core:24.0.0/`) |
| Binary sha256 | `e204e3163185b1bffcd3bf3532c0957d8cc11019eaf8f3dbc3b2fc82a7ab5bb4` (`bin/dashd`) |
| Harness | `contrib/node/sb11-captures/capture_sb11_testnet.py`, run by `run-testnet.sh` from Core's exported `test/functional/` |
| Command | `contrib/node/sb11-captures/run-testnet.sh ~/workspace/dash v24.0.0-rc.3 ~/.rust-dashcore-test/dashcore-24.0.0-rc.3/bin /work/scratch/sb11/capture-testnet http://sb11:sb11@127.0.0.1:19512 19511 dash-mnlist/tests/data/sb11-testnet-v24.0.captures.json.gz` |
| Captured | 2026-10-22T17:18:14Z (`provenance.captured_utc`) |
| File sha256 | `3dec075958bdd74bc858b828c999532cf43d15cb5c955412e6ad3cb8a01c0091` |

## Fields

- `block_hashes`, `headers`: every header from `floor` (1569533) to the tip (1574533),
  `getblockheader <hash> false`.
- `diffs.from_genesis`: `getmnlistd(null, 1573233)`, 1300 blocks below the tip.
- `diffs.step`: `getmnlistd(h - 1, h)` for every h in 1573234..=1574533.
- `qrinfos`: `getqrinfo(no base, cycle)` for the last three `llmq_60_75` cycles (1574496, 1574208,
  1573920), each with `extraShare` unset and set (`extra_share`).
- `chainlocks`: the ChainLocks the last 200 blocks' CbTx carry (`bestCLHeightDiff`,
  `bestCLSignature`), one per locked height (187, at 1574333..=1574532), each with Core's
  `verifychainlock` (`core_verify`, all true).
- `quorums`, `quorum_list`: `quorum list` and `quorum info <type> <hash>` (members included, with
  `minedHeight`) for the used types: 24 `llmq_50_60` (1), 32 `llmq_60_75` (5), 24 `llmq_25_67` (6).
- `provenance`: the binary, the deployments (`getdeploymentinfo`) and the connection count.

The datadir's ISLocks are gone (`getislocks` answers none once a block is ChainLocked), so the
capture has none. Regenerating needs a datadir at the same tip; a later one gives other heights.

# sb11-testnet-fetch-v24.0.captures.json.gz

Core's one `mnlistdiff` for each fetch item 12's restart test makes (SB11 notes D55, DEC-481):
the same kind of node as `sb11-testnet-v24.0.captures.json.gz`, a private Dash Core testnet node
on a reflink copy of the same synced testnet datadir (manager ruling Q1 (a), DEC-481), at the same
tip (1574533, asserted), with no outbound networking: `-testnet -connect=0 -dnsseed=0 -listen=1
-bind=127.0.0.1 -port=19511 -listenonion=0 -upnp=0 -natpmp=0 -discover=0 -disablewallet`
(`provenance.connections` is 0 after the harness disconnected). The pairs are the engine's own
requests, read in two steps: the first the lookup asks, then, with Core's reply to it applied, the
one step 5 asks.

| | |
|---|---|
| Producer | `dashd` (`Dash Core version v24.0.0-rc.3`, subversion `/Dash Core:24.0.0/`) |
| Binary sha256 | `e204e3163185b1bffcd3bf3532c0957d8cc11019eaf8f3dbc3b2fc82a7ab5bb4` (`bin/dashd`) |
| Request | P2P `getmnlistd(baseBlockHash, blockHash)` to a raw peer, the exact `mnlistdiff` bytes kept |
| Harness | `contrib/node/sb11-captures/capture_sb11_testnet_fetch.py`, run by `run-testnet.sh` (`SB11_CAPTURE`) from Core's exported `test/functional/` |
| Command | `SB11_CAPTURE=capture_sb11_testnet_fetch.py contrib/node/sb11-captures/run-testnet.sh ~/workspace/dash v24.0.0-rc.3 ~/.rust-dashcore-test/dashcore-24.0.0-rc.3/bin /work/scratch/sb11/capture-s9/harness http://sb11:sb11@127.0.0.1:19512 19511 dash-mnlist/tests/data/sb11-testnet-fetch-v24.0.captures.json.gz --expect-tip=1574533 --pair=1573336:1574194 --pair=1573336:1573600` |
| Captured | 2026-10-26T13:42:59Z (`provenance.captured_utc`) |
| File sha256 | `c32ea2e2607ca141c046b40c04183910744ff12a042ff26e11f02ad740717055` |

## Fields

- `diffs`: one entry per pair, in request order, with `base_height`, `base_hash`, `height`,
  `block_hash`, the `payload` hex and its `payload_sha256`:

  | Base | Target | Bytes | Payload sha256 |
  |---|---|---|---|
  | 1573336 `000000b4bf12…f133f450` | 1574194 `0000011592…31b81875` | 40,499 | `9b137032ba22caaae2717c8662d3b59c72757310d9c9686475eb890221000d81` |
  | 1573336 `000000b4bf12…f133f450` | 1573600 `0000001bf5…986a9c7b` | 25,108 | `244d713cc5b7756f0a958d47b704ef34356543143350bd97267908547607fb18` |

- `provenance`: the binary, the request form and the connection count.

The first pair was read twice (once alone to find the second request, then with it); both reads
gave the same payload sha256. Regenerating needs a datadir at the same tip.

# sb11-mainnet-v24.0.captures.json.gz

Mainnet block headers from 2,517,678 to 2,518,986 (1,309), the chain of `CaptureRig::mainnet`. It
holds headers only: the rig reads Core's `qrinfo` and tip diff at 2,518,986 from
`dash/tests/data/test_DML_diffs/core_wire/` (`qrinfo_2518986.bin`, `mnlistdiff_tip_2518986.bin`;
see `dash/tests/data/test_DML_diffs/PROVENANCE.md`). Every header is the exact 80 bytes two public Dash Core
mainnet peers sent to a raw P2P peer.

| | |
|---|---|
| Producer | two public Dash mainnet peers on different networks, both subversion `/Dash Core:24.0.7/`, protocol 70242 |
| Request | P2P `getheaders` only, from the block at 2,240,504 (`block_container_2240504.dat`) upward, 2,000 headers per reply |
| Command | `contrib/node/p2p_capture.py --network mainnet --peer HOST:9999 headers 2240504 <hash at 2240504> 2517678 2518986 OUT.bin`, once per peer, then the headers written as below |
| Captured | 2026-12-20T02:23:54Z (`provenance.captured_utc`) |
| File sha256 | `f6a2cdd3323e2c9062d0cc37e485fb52fb544cfe1986e8dff3282293b7122760` |

## Fields

- `floor`: the height of the first header, 2,517,678.
- `headers`: the headers from `floor` to 2,518,986 in height order, as hex.
- `network`, `provenance`: the network, the capture time, the request, and each peer's subversion
  and protocol version.

## Checks

- The two peers' replies were byte-identical: 104,720 bytes, sha256 `4f2c237a…a7d84`.
- The first reply built on the block at 2,240,504, and each later reply repeated the previous
  reply's last header (the tool's checks; it hashes no header).
- The headers chain by `prev_hash` under X11 (`RigChain::new` asserts it), and their hashes equal
  `block_container_2518986.dat`'s at all 72 heights both hold.
- The rig applies Core's `qrinfo_2518986.bin` and `mnlistdiff_tip_2518986.bin` over them. Each
  diff the engine applies (the `qrinfo`'s five to 2,517,688, 2,517,976, 2,518,264, 2,518,552 and
  2,518,840, and the tip diff to 2,518,986) targets a header of the capture, and its coinbase
  merkle proof matches that header's merkle root. The `qrinfo`'s diff to the peer's tip targets a
  block above the capture, and the engine skips it.

The same command regenerates the same headers.

# bl1255-testnet-steps.captures.json.gz

A public testnet peer's replies to a raw P2P peer (BL-1255, DEC-3476): headers, one `mnlistdiff`
from the null base 3,500 blocks below the peer's tip and the step `mnlistdiff` to every block
after it, to one below the tip. Nothing in it is computed by this repository; every payload is
the exact wire bytes the peer sent. The capture was taken once.

| | |
|---|---|
| Producer | a public testnet peer, protocol 70242 (`provenance.peer_protocol`) |
| Request | P2P `getheaders` from the block at 1,574,533 (the tip of `sb11-testnet-v24.0.captures.json.gz`), then `getmnlistd` only: `getmnlistd(null, 1611064)` and `getmnlistd(h - 1, h)` for every h in 1611065..=1614563 |
| Harness | `contrib/node/p2p_capture.py`, its `steps` mode |
| Command | `contrib/node/p2p_capture.py --network testnet --peer HOST:19999 steps 1574533 <hash at 1574533> 3500 5500 OUT.json.gz` |
| Captured | 2026-12-21T06:24:06Z (`provenance.captured_utc`) |
| File sha256 | `706fd616fc1f4465ad80ed25a45c297188563de622ec09861ed3a41b6d952f75` |

## Fields

- `floor`, `tip_height`: 1,609,064 and 1,614,563, 5,500 and 1 below the peer's tip at the first
  connection (1,614,564).
- `block_hashes`, `headers`: every header from `floor` to `tip_height` (5,500), from the peer's
  `headers` replies.
- `diffs.from_genesis`: `getmnlistd(null, 1611064)`, 106,419 bytes.
- `diffs.step`: `getmnlistd(h - 1, h)` for every h in 1611065..=1614563 (3,499), 2,180,778 bytes in
  all, 448 to 12,354 each.
- `provenance`: the capture time, the request, the peer's protocol version, the tip height the
  last connection's `version` message gave (`peer_start_height`), and the connections the tool
  used: it opened a new connection to the same peer after every 100 replies (`connections` 35,
  `replies_per_connection` 100).

## Checks

- Every base is null or the block before the target, by hash from the peer's own `headers`
  replies; each reply's base and block hash equal the request's (the tool's checks), so every
  request has its base on the active chain below its target.
- The headers chain by `prev_hash` under X11 and their hashes equal `block_hashes`
  (`TestnetChain::new` asserts both).
- The tool's output also named the peer's subversion in `provenance`. That one field was removed
  before the file was added (the tool no longer writes it); the rest of the JSON is the tool's
  output unchanged, whose own file sha256 was
  `7e701819c0579f678f76a522fe0bd8423d641a892f61662145de62801b740557`.
- `src/tests/rewant.rs` (`no_work_block_is_asked_again_over_a_deeper_capture`) reads it: it
  answers each engine `getmnlistd` with the peer's reply composed from these diffs.

Regenerating gives other heights; the test reads them from the file.

# bl1255-testnet-qrinfo.captures.json.gz

A testnet peer's replies to dash-spv's own masternode requests during one initial sync (BL-1255,
DEC-3498 (3), DEC-3499 (5)): every `mnlistdiff` and `qrinfo` reply the client received from its
one peer, each with the request it answers, and the headers the replies need. Nothing in it is
computed by this repository; every payload is the exact bytes the peer sent. The capture was taken
once.

| | |
|---|---|
| Producer | a testnet peer, protocol 70242 (`provenance.peer_protocol`) |
| Request | the client's own: 2 coverage `getmnlistd`s, the engine's step-5 `getmnlistd`s and one step-5 `getqrinfo(no base, 1614528)`, and the Tip slot's `getmnlistd(null, 1614750)` (`requests`) |
| Harness | dash-spv at b1b88c6533 with the BL-1255 run logging and a capture-only patch, `dash-spv --network testnet --peer <one peer> --birth-height now`, stopped at the first DEC-3478 (2) stop (a second level of requests) |
| Captured | 2026-12-21T14:00:28Z to 14:00:41Z (`provenance.captured_utc`, `last_reply_utc`) |
| File sha256 | `cb9c13fdba61869740e20257fbbc785c61f3f318d4ab7f77ef1a9f383189bac6` |

## Fields

- `network`: `testnet`.
- `floor`, `tip_height`: 1,612,200 and 1,614,750; the peer's tip at connection was 1,614,750
  (`provenance.peer_start_height`). The floor is the lowest height any reply names (1,612,776)
  less 576.
- `block_hashes`, `headers`: every header from `floor` to `tip_height` (2,551), from the peer's
  `headers` replies.
- `diffs.from_genesis`: 40 null-base replies, 1,613,800 to 1,614,750, 4,260,015 bytes: the 2
  coverage lists (1,614,430 and 1,614,742), 37 step-5 replies and the Tip slot's (1,614,750).
- `diffs.based`: 2 replies from a list the client already had (1,613,392 from 1,613,368,
  1,613,776 from 1,613,656), 19,703 bytes. They answer requests registered in the call that
  applied the `qrinfo`, and came during the shutdown; the client applied neither.
- `diffs.step`: none.
- Each `diffs` entry: `base_height` (null for the null base), `base_hash`, `height`, `block_hash`,
  `payload`, `received_utc`, `seq` (arrival order, shared with `qrinfos`), `reencode_equal` and
  `request`, the request it answers as the client sent it: `kind`, `target`, `target_height`,
  `target_height_from_headers` (the target's height in the captured headers, equal to
  `target_height` in every request), `bases`, `base_heights` (each base's height in the
  headers, null for the null base), `sent_utc`, and the pump's class, attempt and round in
  `note`.
- `qrinfos`: the reply to `getqrinfo(no base, 1614528)`, `extra_share` false as sent, 246,139
  bytes, `seq` 39, with `payload`, `received_utc`, `reencode_equal` and `request` as above.
  `request_height` is the cycle the request names (1,614,528), and `base_heights` its bases'
  heights (none: it named no base). `diff_heights` gives each diff's base and target: the diff to the peer's tip
  (1,614,520 to 1,614,750), H (1,614,232 to 1,614,520), H − C, H − 2C, H − 3C, and H − 4C from
  the testnet genesis block to 1,613,368 (`unknown` there: the headers do not reach genesis; the
  engine takes a genesis base as the empty list, so no header is needed for it). It has no extra
  cycle.
- `requests`: the 45 requests the client sent, in order (44 `getmnlistd`, 1 `getqrinfo`), each
  with the fields of a `request` above and `answered`, whether a reply came (43 did).
- `provenance`: the capture times, the request, the peer's protocol version and start height,
  and a note of what the capture tool leaves out.

## Checks

- Each payload re-encodes to its bytes (`reencode_equal`); each `mnlistdiff` reply's base and
  block hash equal its request's.
- The headers chain by `prev_hash` under X11 and their hashes equal `block_hashes`
  (`TestnetChain::new` asserts both).
- The file is the capture as written, unchanged; nothing was dropped. Its decompressed JSON has
  no IPv4-like string, no `Dash Core`, no user-agent field and no port or address field.
- `src/tests/rewant.rs` reads it: `a_step_5_getqrinfo_reply_brings_no_second_level_of_requests`
  applies the coverage lists and the step-5 replies in `seq` order, through the `qrinfo` (the
  Tip slot's reply, `seq` 40, and `diffs.based` come after it and are not read), and
  `a_getqrinfo_reply_keeps_the_mark_on_a_marked_work_block` applies five of them; the four
  tests beside it apply four or five from the same start.

Regenerating needs a new testnet run and gives other heights.

# t6-q4b-key-mutation.goldens.txt

T6 Q-4b-0's goldens: computed by this repository, not captured. `key_mutation_goldens`
(`src/tests/key_mutation.rs`) writes it with `T6_Q4B_WRITE_GOLDENS=1` and otherwise recomputes every
line and asserts the file equal. It was produced at `4c6c8f0506`, before Q-4b changes how the
commitment side-cars decode, so that slice can show nothing moved.

Over the four captures above, for each `mnlistdiff` and `qrinfo` payload with a new quorum: the first
new quorum in wire order whose public key, serialized under the other BLS scheme (legacy ↔ basic),
is a valid key there and not under the commitment version's scheme gets those 48 bytes in place of
its own, nothing else changed (payloads with none are skipped, and counted). Each mutated payload is
applied where the capture's replay (the module's doc) applies the original. One line per mutated
payload: the capture, the payload's kind and index in the capture, the mutated quorum's position,
its `commitment_hash`, the quorum root step 4 computes for its list (`none` when step 4 does not
run on it, below CbTx version 2 included), the SHA-256 of the `Q` row the store writes for it
(`none` when none is written), and the engine's verdict (`accepted`, or the refusal's `Debug`; a mutated payload that does not
decode is `none none none decode <the decode error's Debug>`). The
first line is a `#` provenance line.
