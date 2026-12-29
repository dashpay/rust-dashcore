# GS1 signer recordings (dashd v24.0.6, regtest)

- **Network:** regtest, under `-mocktime`; ports below 32768.
- **Recorder:** `contrib/node/gs1-transcripts/capture.py`, run with `python3 -I`
  from the venv the GV1b reproduction steps build.
- **Core version:** dashd v24.0.6 release,
  `~/.rust-dashcore-test/dashcore-24.0.6/bin/dashd`, binary SHA256
  `9fa749c4102e8e443a691eb0a2bb5175183345ad897b845795f0a0553367e1a2`. `G.setup.json.gz` was built with the v24.0.0 release when the
  cases were first recorded; the cases were re-captured with v24.0.6 from
  it. Core line cites are read at the oracle pin (`dash-oracle-sys/pins.txt`)
  unless the text names a tag.
- **Bootstrap:** the frozen GV1b chain,
  `dashd-governance/tests/fixtures/dashd-v24.0.0/bootstrap.json.gz` (179 blocks),
  then `G.setup.json.gz`, the blocks `--build-setup` added. Every case replays
  both into a fresh wallet-disabled release node before its transcript starts.
- **Record grammar:** GV1b's, as
  `dashd-governance/tests/fixtures/dashd-v24.0.0/PROVENANCE.md` defines it, plus
  four records:
  - `operator LABEL PROTX TXID:N`: the recording masternode's label, its
    ProRegTx hash and its collateral outpoint;
  - `expect-govobj N HEX` and `expect-govobjvote N HEX`: the message on the line
    before it, sent to peer N, is the recording masternode's own object or vote.
    Replays must emit these bytes;
  - `restart T` replaces GV1b's bare `restart`: the node stops and starts again
    on the same datadir and arguments, except `-mocktime=T`. G7 restarts at the
    current mock time, so no clock jump crosses the restart; G6-ibd restarts
    three days ahead, into IBD. The `time T` record that follows repeats T.

## Keys

- **Label scheme (Q4).** Each key is derived from a fixed label: the scalar is
  `sha256(label)` as a big-endian integer, reduced modulo the curve order (the
  BLS12-381 group order for operator keys, secp256k1's for the others).
  - `gs1-operator-0`: the recording masternode's operator key (ProTx service
    `127.0.0.1:29440`). Its node runs with this key.
  - `gs1-operator-1`: the second masternode (service `127.0.0.1:29442`,
    no node). It signs every trigger the recording masternode did not build:
    - G2: the trigger identical to M's plan, delivered first;
    - G3: the identical trigger for the second cycle (Core does not check that
      its signer is the projected payee, and operator-1 is not shown to be);
    - G4: the competing, the not-yet-mature (next cycle) and the outdated trigger;
    - G6: the live competing trigger for the next cycle, delivered while M is
      not READY;
    - G8: the identical trigger M votes NO on before the proposal is approved;
    - G10: the competing trigger;
    - G11: the competing trigger after the first reorg and the late one after
      the second;
    - G12: the trigger delivered between tips h-1 and h.
  - `gs1-operator-2`: the operator key G6 and G10 move the recording
    masternode to (ProUpRegTx).
  - `gs1-owner-N`, `gs1-voting-N`, `gs1-payout-N`, `gs1-collateral-N`,
    `gs1-change-N`: owner, voting, payout, collateral and change keys of
    masternode N; `gs1-change-proposals` and `gs1-payee-*` for the proposals.
- **Funding.** The two 1,000 DASH collaterals, the proposal collaterals and their
  fees spend the bootstrap's coinbase outputs (blocks 1-179) to
  `yYdShjQSptFKitYLksFEUSwHe4hnbar5rf`. Its key is Core's public test-framework value
  `PRIV_KEYS[0]`, `test/functional/test_framework/test_node.py:185` at Core v24.0.0. The recorder
  reads it from that file at run time (`--core`, a Dash Core git checkout with
  the `v24.0.0` tag), checks that it derives the address above and holds it in
  memory only. These fixtures carry its public key and signatures (in the
  setup blocks) and nothing else derived from it. Every block the setup and the
  cases mine pays its coinbase to `OP_TRUE`. The G6/G10 ProUpRegTx fee spends
  the recording masternode's registration change output (`gs1-change-0`).

## Replay contract

- **Relay batching.** dashd announces governance objects and votes from a
  relay task that runs every 1 s of wall time on regtest
  (`governance/net_governance.cpp:69-77`). The recorder waits 1.5 s of
  quiet after each tip, but under load an item can still move into another
  `inv` or past the next record. A replay compares the announced inventory,
  the fetched `getdata` items and the signer's `govobj`/`govobjvote` messages as
  a multiset per checkpoint segment (the records between two `check gobject`
  lines), not `inv` message boundaries or positions inside a segment. `--check`
  compares the same way. Inside a segment that spans several tips, the multiset
  does not pin the tip a signer message came at; the decision lines, assigned
  by the log-alignment rule below, pin it.
- **Log alignment.** `log` records are collected when a checkpoint runs and at
  shutdown or restart, not interleaved with messages. Within them the signer
  for tip h (`ActiveContext`, registered first, `init.cpp:2196,2223`) logs
  before `CGovernanceManager::UpdatedBlockTip -- nCachedBlockHeight: h`. Assign
  decision lines by position, not by height value: the lines after one
  `nCachedBlockHeight:` line, up to and including the next, belong to the tip
  that next line reports. Startup after a restart can log the same height twice
  (G7, 211), the heights go backwards at reorgs (G11), and G6-ibd logs no such
  line (no decision line is expected there).
- **Decision lines.** The signer lines a replay compares, per tip:
  `CreateSuperblockCandidate`, `CreateGovernanceTrigger --`,
  `VoteGovernanceTriggers --` and `VoteFundingTrigger --`.

## What each case pins

Every claim not listed below shows in the signer's own messages (`expect-*`)
or in the checkpoint JSON. These claims show only in the decision lines,
because a signer missing the named check would send the same bytes:

| Case | Claim | Decision lines the replay must match |
|---|---|---|
| G1, G3, G6, G8 | the NO deadline: no NO vote while the tip is more than three blocks before the planned superblock and M has no trigger to vote YES for | `VoteGovernanceTriggers -- Not voting NO-FUNDING at height:H, waiting for a trigger for superblock:S` at tips 230-233 (G1, G8), 230 (G3) and 211-216 (G6) (`signing.cpp:232-237` returns before the NO loop); a signer without the deadline logs `Not voting NO-FUNDING for outdated trigger:<h>` at G1's and G8's tips and nothing at G3's and G6's |
| G6 | outside the window (tips 220-225, M not the payee) | `CreateGovernanceTrigger --`: none from 220 to 229 (`signing.cpp:43-45` returns first); a signer without the gate logs `we are not the payee, skipping` at 221-225. Tip 226, M's payee tip outside the window, shows in messages: no `expect-govobj` |
| G6 | not READY (227-231, with operator-1's live trigger for 240) | `VoteGovernanceTriggers --` / `VoteFundingTrigger --`: none (`signing.cpp:186` returns silently); a signer without the gate casts no NO vote here either, but logs `VoteGovernanceTriggers --` lines: the skip of `<live>`, whose maturity window has not started, at 228 and 229, and the NO deadline's `waiting for a trigger for superblock:240` at 230 and 231 (`signing.cpp:232-237`). `CreateGovernanceTrigger -- we are not the payee, skipping` at 230 and 231 is Core's: the plan and payee check do not test READY |
| G7 | the restart restores voted-yes | `VoteGovernanceTriggers -- Not voting YES-FUNDING for trigger:<M's>, we voted yes for it already` at the first tip after the restart (212). From 212 through M's payee tip 218, each tip logs `VoteGovernanceTriggers -- Not voting NO-FUNDING for trigger:<M's>, we voted yes for it already` (`signing.cpp:263-268`) and no `CreateSuperblockCandidate`, `CreateGovernanceTrigger --` or YES-FUNDING line (`signing.cpp:46` returns first). A signer without the record check re-sends the stored YES, which dashd drops (same vote; `object.cpp:444-457`) |
| G8 | no YES after M's NO (the decision; the missing vote also shows in messages after the clock step) | `VoteGovernanceTriggers -- Not voting YES-FUNDING for trigger:<h>, we voted no for it already` at each window tip |
| G10 | no votes at the key-change tip | no `VoteGovernanceTriggers --` / `VoteFundingTrigger --` line at h; a signer without the gate reaches the NO deadline at h and logs `Not voting NO-FUNDING at height:h, waiting for a trigger for superblock:220` (`signing.cpp:232-237`); it casts no NO vote. `CreateGovernanceTrigger -- we are not the payee, skipping` at h is Core's (null proTxHash) |
| G11 | no re-creation after the reorg to 211 (voted-yes kept) | no `CreateGovernanceTrigger --` or `Not voting YES-FUNDING` line at the reconnected tips 212-219 (`signing.cpp:46` returns first); a signer that lost voted-yes logs `Not voting YES-FUNDING for trigger:<M's>, we voted yes for it already`. After the second reorg, below the superblock (voted-yes was reset at 220), that line at 219 is Core's restore path |

- **G6 unsynced** (tip 210) shows in the checkpoint: relay is silent while
  unsynced (`governance.cpp:149-177`), but a trigger built anyway would be in
  `unsynced-window-tip`'s object list.
- **G6-ibd** isolates IBD. In IBD dashd requests no governance inventory
  (`net_processing.cpp:4613-4616`), so the proposal and M's vote arrive out of
  IBD; a `restart` three days ahead puts the node in IBD, its startup Init
  sets READY (`init.cpp:2584`, `active/masternode.cpp:112-173`), and `mnsync
  next` reaches FINISHED, which a tip in IBD keeps (`masternode/sync.cpp:126-127`
  return before the IBD reset at 134-141). At the window tip, where M is the
  first payee, only `active/context.cpp:95-96` stops the signer: a signer
  without it would add a trigger, which the `ibd-window-tip` checkpoint would
  list.
- **G5** pins both orderings. The equal-yes E pair (`--build-setup` suffixes
  the names until this holds) sorts `ceb1acd131855fff3b20762971dd7f8cae2248bdccfe986f8e531fb26680be1b` first by `UintToArith256`
  (Core's order, `governance.cpp:1365-1369`; it fills the budget and the other
  does not fit) and `a43a1ff684cdaabb55e2d3a1b23c3ae0552d2386a41422dd8c4996b1495781df` first by memcmp, so a memcmp sort pays the
  other one. C `60f8c154a37d7caea10d8e95d866df50ed3f6344a83865488ee22f0d7cf4f324` has two yes votes and is filled first, but its hash is
  below the arith winner's, so the final sort (`signing.cpp:114-116`) puts the
  winner before C in the trigger.

## Reproduction

```sh
DASHVERSION=24.0.6 python3 -I contrib/setup-dashd.py
# venv: as in dashd-governance/tests/fixtures/dashd-v24.0.0/PROVENANCE.md
VENV/bin/python3 -I contrib/node/gs1-transcripts/capture.py --build-setup --core ~/workspace/dash
VENV/bin/python3 -I contrib/node/gs1-transcripts/capture.py
VENV/bin/python3 -I contrib/node/gs1-transcripts/capture.py --check
VENV/bin/python3 -I contrib/node/gs1-transcripts/capture.py --selftest
```

`--build-setup` is the only step that reads the funding key. A rebuilt setup
changes every hash and must be followed by every case. The committed setup was
built with v24.0.0 and `--build-setup` now runs v24.0.6, so the committed
cases reproduce from the frozen setup without it. `--check` re-records
G1 from the frozen setup and compares it with the stored file, excluding
runtime ports, the version nonce and MNAUTH challenge, ping nonces, log wall
timestamps and `verificationprogress`, and comparing relayed items per
checkpoint segment (see Replay contract).

## Files

| File | Bytes | SHA256 |
|---|---|---|
| `G.setup.json.gz` | 8641 | `d7bafd0c1ab023fd2d7897ee5fca0f6777080af5f59456091515d8903239c3be` |
| `G1.txt` | 241860 | `3296b900999609643bd08b82950ac1338373d0e2b924f5580920ab9dbb684a3b` |
| `G10.txt` | 39389 | `0204aad39b053bb2362959918bbea282596f17bba60645a1155d70249cf32485` |
| `G11.txt` | 148990 | `8b5a344137526d86112cd864cb110456634a61ea8e1a36dc58f7dcc471ba226f` |
| `G12.txt` | 88833 | `0c81c06afa9f23c7a9dfb7662b811028370410894cef5581a700f2d8991a8ce9` |
| `G2.txt` | 39608 | `e315b1d98784ccdc092cabcbcd35ee1cf3552d6e469ce1db9c6d1fd2fe57a1d6` |
| `G3.txt` | 171384 | `6c316370407fdbd9aa594001919d1516a5e63a3fc145859c07b0c270f4df0af7` |
| `G4.txt` | 123028 | `087ff93dab58e25bf0c553477089f26bcc2a5d5fec17fcd4d68a761c501493b1` |
| `G5.txt` | 50046 | `438af23e4a82b33a4d89fc6778ae717262b229f121daf8cda9a4e5aeb0e826a3` |
| `G6-ibd.txt` | 31443 | `c94d731b07df18a7d01a90038cf428ea1350dff51464740b6e8ec8a991091b95` |
| `G6.txt` | 171120 | `26ed767ddc61bd5cfb6dcd7bea32551d8fcc831c43cff1b2d134899704c47af7` |
| `G7.txt` | 85327 | `60a11c313acaa603536c28ab20d89cf7df8f4b09fb8cf4e54ea941a6c39c9af7` |
| `G8.txt` | 210188 | `f3ff9d9451b85bddfddf9f92a444f03c15026da4bc6ed32fe6ab01b11fc063a9` |
| `G9.txt` | 48844 | `9958bd59ea343168d7ad346aedd74e916a7255445a8bddafb5c8f73b874ca348` |
