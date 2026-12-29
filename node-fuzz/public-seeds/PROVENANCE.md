# Public seeds

## `diff_p2p_<command>/` (O2c)

The overlay targets' seeds, written by `cargo run -p node-l1 --features oracle --example
overlay_seeds` (node-l1 `examples/overlay_seeds.rs`). Each file is one target input (the header
`node_l1::overlay` reads, then the payload), named by the first 8 bytes of its SHA-256; identical
inputs are one file. The inputs are:

- every case of BS8's Core-judged corpus, dash-oracle-sys `tests/data/bs8-core-overlay.json5`
  (base-sdk `pkgs/p2p_core/corpus/core_overlay.json5` at dbe245f, read by bs8-judge against the
  v24 pin; see that directory's PROVENANCE.md), on its recorded stream version, BLS scheme and
  qdata limits;
- the O4 mnlistdiff and qrinfo fixtures (`test-vectors/golden/*-core-ground-truth.json`, payloads
  served by Dash Core) of at most 64 KiB, on `PROTOCOL_VERSION` (70242) with the basic scheme.

node-l1's `l1_overlay` test checks every one of these against the in-process oracle (v24.0):
none diverges. Regenerate after a change to the corpus, the fixtures or the input layout; the
example overwrites files of the same name and leaves others, so delete the directories first.

## `coreimport_leveldb/`

These model seeds exercise the LevelDB reader's raw decoders, structured table lookup and
metadata-only inspection. The source fixtures are the deterministic cases in
`node-fuzz/src/models/coreimport_leveldb.rs`: malformed and truncated log, manifest, table and
batch bytes; source-order and tombstone mutations; one-to-three data-block tables with
payload-selected separators; BuiltinBloomFilter2 metadata with optional bit flips; and inspection
images for `blocks/index` and `chainstate` whose `blk*.dat` files are empty. Each input starts with
one mode byte: `0` through `4` select raw decoder cases, `5` selects the structured differential
model, and `6` selects inspection; the remaining bytes are the fixture or mutation payload.

Files are named with the SHA-256 of the complete mode-prefixed input, followed by
`.leveldb-seed`. To regenerate the directory, rebuild the deterministic fixture corpus from the
model's unit cases and structured/inspection payloads, prepend the mode byte, write each complete
input, and replace each file with `$(sha256sum INPUT | cut -d' ' -f1).leveldb-seed`; delete the
directory first so removed fixtures do not remain. The target is registered as
`coreimport_leveldb` in `node-fuzz/targets.toml` and its public corpus is replayed by the model
test before publication.

`0ddf28c227aa0b119a6f265cf813211dab77689087e129e9bf13366fb26b6164.leveldb-seed` is not a fixture:
it is the 47-byte, unminimised vector of fuzz cluster `9881413be4a8` (public route, pin v24.0),
found by the `coreimport_leveldb` smoke at rust-dashcore 997c428aa76d with oracle 586c0ebb45df.
`coreimport_leveldb_duplicate_rows_refuse_only_covered_keys` replays it.

## `diff_mnlist_*/`, `diff_unique_hash/` (EV2a), `diff_dml_apply/`, `diff_dml_block/`, `mnlist_payee_queue/` (EV2b)

The EV2a targets' seeds (`node_l1::dml`), written by `cargo run -p node-l1 --features oracle
--example dml_seeds` (node-l1 `examples/dml_seeds.rs`), named as above. The inputs are:

- Core's lists, diffs and canonical-reader mutation inputs in dash-dml `tests/data/codec/`
  (written by Dash Core v24 through `contrib/node/ev2a-codec-probe`; see that directory's
  README), each list also in the evodb encoding the v24 oracle writes back;
- edit scripts (`diff_mnlist_diff` mode 0) and operation histories (`diff_mnlist_order`),
  splitmix64 bytes from fixed seeds: inputs only, judged by the oracle when run;
- `node_l1::dml::unique_seeds`: one value of each unique-property type and class, each in
  Core's domain; `l1_dml` checks that each reaches its property (and operator-key scheme) and
  both accept it;
- `diff_dml_apply/` (EV2b): each of O2a-EV's crafted cases (`dash-oracle-sys/tests/data/
  dml-crafted-v24.0.json`) with one operation of each kind, and with a splitmix64 operation
  script; inputs only, judged by the oracle when run;
- `diff_dml_block/` (EV2b D54): checked sequences of each case, crafted and testnet's DIP3
  enforcement block, with one operation of each kind and with splitmix64 operation scripts,
  plus (D56) probed sequences (`FLAG_PROBE`), one per case, probe step, arm and operation kind;
  inputs only, judged by the oracle when run (the target also reads `diff_dml_apply/`);
- `mnlist_payee_queue/` (EV2b): EV2 §6.2's payee fixtures (`node_l1::dml_payee::fixtures`) and
  splitmix64 operation scripts in each of the target's six eras; node-l1's `l1_payee_queue`
  test runs the fixtures, and the scripts are judged by the oracle when run.

node-l1's `l1_dml` test runs every target on every one of these against the in-process oracle
(v24.0): none diverges. Regenerate as above.

## `diff_quorum_members/`, `diff_type_enabled/`, `diff_scan_quorums/`, `diff_select_quorum/` (LQ1a)

The LQ1a targets' seeds (`node_l1::llmq::seed_inputs`), written by `cargo run -p node-l1
--features oracle --example llmq_seeds` (node-l1 `examples/llmq_seeds.rs`), named as above. The
inputs are regtest scenarios (the activation tables, LLMQ_TEST of 3 and of 5, nine masternodes
always present or absent every third block), mined commitments at the DKG cycles, and calls in
the shapes of `l1_llmq`'s boundary rows or splitmix64 bytes from fixed seeds: inputs only, judged
by the oracle when run.

node-l1's `l1_llmq` test checks that each file is current and runs its target on it against the
in-process oracle (v24.0): none diverges. Regenerate as above, after deleting the directories.

## `diff_bls_decode/` (BS11a-1)

The BLS decode target's seeds (`node_l1::bls`), written by `cargo run -p node-l1 --features oracle
--example bls_seeds -- <bls_wrapper.json5>` (node-l1 `examples/bls_seeds.rs`), named as above,
from base-sdk's Core-judged BLS wrapper corpus `pkgs/pkc/corpus/bls_wrapper.json5` at the pinned
revision (8382b76; the file is unchanged since dbe245f, see its header for provenance). Each is
the first sample of one eager class (42 public-key, 57 signature and 11 secret-key classes) as
raw input on every leg: public keys and signatures eager and lazy, secret keys eager, each under
both flags: 410 files, as two pairs of classes share their first sample (public-key `tors_3` and
`x0_101`, signature `x0_legacy_s1` and `x0_basic_s0`). The example replaces the directory.

node-l1's `l1_bls` test checks every one of these against the in-process oracle (v24.0): none
diverges. Regenerate as above.

## `diff_bls_arith/` (BS11a-3)

The BLS arithmetic target's seeds (`node_l1::bls_arith`), written by `cargo run -p node-l1
--features oracle --example bls_arith_seeds -- <arith.json5> <relic.json5>` (node-l1
`examples/bls_arith_seeds.rs`), named as above, from base-sdk's Core-judged step scripts
`pkgs/pkc/corpus/bls_oracle/{arith,relic}.json5` at the pinned revision. Each row is one seed:
its objects loaded raw, its register operands picked as the target picks them, its `VERIFY`
steps left out (23 files). The example adds one torsion script per group, cofactor part and
generator bit under each flag (52 files: G2 has a seventh part, its 448-bit prime's): 75
files. It also writes `bls_engine_model`'s seeds
(`node-fuzz/seeds/bls_engine_model/`, 12 files). The example replaces both directories.

node-l1's `l1_bls_arith` test checks every one of these against the in-process oracle (v24.0):
none diverges. Regenerate as above.

## `diff_bls_aggregate/`, `diff_bls_threshold/`, `diff_bls_ies/` (BS11b)

The seeds of the BLS wrapper targets (`node_l1::bls_wrapper`, BS11b D25), written by `cargo run
-p node-l1 --features oracle --example bls_wrapper_seeds` (node-l1 `examples/bls_wrapper_seeds.rs`),
named as above. They are scripts built by the example, not read from a corpus, each run under
both flags, over Group keys and signatures, zero (invalid) objects, kept elements (a failed
in-place op's receiver) and legacy-decoded torsion points:
- `diff_bls_aggregate/` (24 files): the insecure aggregates (span and pair), `SubInsecure`, the
  secure aggregate and `VerifySecureAggregated` over 1, 2, 4 and 8 signers, duplicate keys,
  unequal and empty lists, and `GetHash()`'s cache;
- `diff_bls_threshold/` (20 files): `SecretKeyShare`, `PublicKeyShare` and `Recover` for
  thresholds 2 to 5 over each id class, the recovered signature verified, and each refusal
  (too few coefficients or shares, repeated ids, ids equal modulo r, a zero id, unequal lists,
  invalid operands), with and without an in-place receiver;
- `diff_bls_ies/` (16 files): `DHKeyExchange`, then multi-recipient encryption over each
  plaintext class and its refusals, and the decryption of each container and blob as made and
  mutated (truncated, a byte flipped, the other flag, a trailing byte), with the secret key
  each plaintext holds under each flag.

The example replaces these three directories (and `diff_bls_verify/`, below). node-l1's
`l1_bls_aggregate`, `l1_bls_threshold` and `l1_bls_ies` tests check every one of these three
targets' seeds against the in-process oracle (v24.0): none diverges. Regenerate as above. Since
BS11a-4 every verification in them is compared, a legacy one over a point with no usable element
included.

## `diff_bls_verify/` (BS11a-4)

The seeds of `diff_bls_verify` (`node_l1::bls_wrapper`, BS11a-4 D10), written by the same example
into their own directory, named as above, each script run under both flags (22 files): `VERIFY`,
`VERIFY_AGG` and `VERIFY_SEC` over 1, 2 and 4 signers, accepting and refusing; distinct and
repeated hashes; unequal and empty lists; the insecure and secure aggregates of one message
verified; and invalid objects, kept elements (a failed in-place op's receiver) and
legacy-decoded torsion points, alone and in aggregates. node-l1's `l1_bls_verify` test checks
every one against the in-process oracle (v24.0): none diverges.

## `diff_quorum_members_rot/` (LQ1b)

Written by the same example from `node_l1::llmq::seed_inputs` (its `rot_seed_inputs` part).
The inputs are rotated regtest scenarios to height 279: V20 never, at 2 and at the cycle of 48;
V19 at 2, 73 and 74 (either side of the cycle of 72's `height + 1` test); DIP0024 at 2 and 48;
LLMQ_TEST of 3 and of 5. Each holds twelve masternodes always listed, or sixteen whose lists
change (registrations, removals, phases, a ban, an unconfirmed one, reused services and keys,
and state changes between cycles). The calls are precomputes connecting every cycle base,
members calls out of cycle order around a restart, rows seeded in every mode before an undo, or
splitmix64 bytes from fixed seeds: inputs only, judged by the oracle when run. `l1_llmq` checks
them as above.

## `diff_coins_ops/` (O2a-CO, CH2c)

The coins-cache differential's seeds (`node_l1::coins_ops`, registered by CH2c), written by
`cargo run -p node-l1 --features oracle --example coins_ops_seeds` (node-l1
`examples/coins_ops_seeds.rs`). Each file is one hand-written input from node-l1
`tests/support/coins_ops_seeds.rs`, named as there, behind its mode byte (CH2c D3: 0 aligned, 1
hidden): `script_from_bytes` reads the rest into an op script over CH2's cache and overlay, which is
run against Core's coins views (`oracle_coins_ops`). The
scripts cover tip adds (with and without possible_overwrite, unspendable outputs), spends, reads,
Uncache, best blocks and flushes, and block views that commit or drop. They also reach both of the
harness's by-design differences (O2a-CO notes D13). CH2c's seeds add Core's map entries (ENTRY)
and, in hidden mode, F's freeze, W steps and releases between Core's flushes, ending at both
flush-point differences, a frozen FRESH coin spent twice (the re-spend rule), and a coin added
FRESH over the database's unspent one (D26: compared in aligned mode, ended at the freeze in
hidden mode, compared when spent before one, and ended where only CH2 refuses it because F holds
the coin). node-l1's `l1_coins_ops` test checks every one against the in-process
oracle (v24.0), with Core's DynamicMemoryUsage after every op: none diverges.

## `diff_chain/` (O2b-3a)

`diff_chain`'s seeds, written by `cargo run -p node-l1 --features oracle --example chain_seeds`
(node-l1 `examples/chain_seeds.rs`): each program in node-l1 `tests/chain_seeds/*.prog` encoded
to the bytes that decode to it, named as above. The programs are synthetic regtest chains
(blocks the generator builds from the image, OP_TRUE outputs); node-l1's `l1_chain` test runs
every one of them on S0 and S1. Commit the programs, regenerate the bytes: delete the directory
first, as above.
## `diff_chain_s0/`, `diff_chain_par/` (O2b-4 4a)

The Diff targets' seeds, `chain-v2` (node-l1 `chain-encodings.toml`, O2b-4 §3a.2): the same
programs in node-l1 `tests/chain_seeds/*.prog` encoded by the `chain-v2` encoder, written by the
same example, which writes every chain target's directory from `chain-encodings.toml`. A program
with no bank intent has the same bytes under both encodings, so today these hold `diff_chain`'s
files; they are kept apart because a byte string means something different under each decoder.
Every `chain-v2` target also gets the programs in node-l1 `tests/chain_seeds/chain-v2/*.prog`
(O2b-4 4f2's spork 19 programs and 4e1's, below; `chain-v1` never gets them), so these hold 107 files.
node-l1's `public_seeds_are_each_encoding_s_compile` test holds each directory to exactly its
encoding's compile. Regenerate as for `diff_chain/`: delete the directories first.

Of those `chain-v2` programs, 84 are O2b-4 4e1's (OD-L3-139): synthetic programs, one per bank slot, block operator, structural site, op class and named row the census overlay
names, each a regtest chain the generator builds from the image. `diff_chain`'s `chain-v1` seeds never hold them.
## `diff_chain_par_p3a/`, `diff_chain_p3b/` (O2b-4 4b)

The planted searches' seeds, `chain-v2`: the same example's compile of the same programs, less
the two whose bugs these targets search for (`w_p3a.prog`, `w_p3b.prog`; node-l1's
`PLANT_SEARCH_EXCLUDES`), plus the 92 `chain-v2` programs (4f2's eight spork programs and 4e1's 84) less
`chain-v2/inv-queued-script-then-bip68.prog`, which reaches P3a (W-P3a's witness less its final `extend`; OD-L3-169),
so 104 files each. The same test holds each directory to exactly that
compile. Regenerate as for `diff_chain/`: delete the directories first.
## `diff_chain_prodflush/` (O2b-4 4c)

Leg B's seeds, `chain-v2`: the same example's compile of the shared programs and of node-l1
`tests/chain_seeds/diff_chain_prodflush/*.prog` (fan-out blocks at `-dbcache=4`, a reorg, and
KILL and CLEAN restarts after the mirrors, a whole block budget of fan-out blocks), plus
`chain-v2`'s programs (4e1's 84 bank, operator, structural and row programs and 4f2's eight spork
programs), so 118 files. Six of the target's own programs
(`hold_*.prog`, OD-L3-119) are hold twins of others: the same input with `start hold`, header bit
1, so the corpus starts with both W schedules. A restore at T_RECENT arms no LEFT_IBD (BL-969),
so the `*pf_*.prog` programs start in IBD and leave it at their second block, whose LEFT_IBD
freeze the fan-out blocks build on; two of them, `hold_pf_left_ibd_*.prog`, do only that before a
KILL and a CLEAN restart. The same test holds the
directory to exactly that compile. Regenerate as for `diff_chain/`: delete the directories
first.

Leg B reconciles after every mirror of a job that keeps Core's dirt (BL-813, DEC-1447), so kept dirt across op boundaries is not compared; BL-815 restores it.
## `diff_chain_evo_s3/`, `diff_chain_evo_s5/`, `diff_chain_evo_s5a/`, `diff_chain_evo_p4a/` (O2b-5e)

The evo schedules' seeds, `chain-evo1`: the same example's compile of the shared programs and of
node-l1 `tests/chain_seeds/diff_chain_evo_<schedule>/*.prog` (each evo family's named-row and
`evo.reject.*` programs, synthetic chains the generator builds on the schedule's image in
`test-vectors/evo-v24/`). Two S3 programs are the same `extend main 1`, so one file: 136 files on
S3, 20 on S5 and 19 on S5a. P4a's planted search takes S3's programs less W-P4a's witness
(`evo.protx.two_reg_one_block.prog`) and the reject program built on it
(`evo.reject.protx_upserv_dup_netinfo_block.prog`; node-l1's `P4A_SEARCH_EXCLUDES`): 134 files. The same test
holds each directory to exactly that compile. Regenerate as for `diff_chain/`: delete the
directories first. `diff_chain_evo_s4/` and `diff_chain_evo_p4b/` are S4's and P4b's the same way:
23 files (two programs the same cycle-base refusal), and 22 less W-P4b's (`P4B_SEARCH_EXCLUDES`).
`diff_chain_evo_is/` is S3is's under `chain-is1` (O2b-5f): the shared programs and node-l1
`tests/chain_seeds/diff_chain_evo_is/*.prog` (the InstantSend family's named-row, operator and
`evo.reject.is_conflict_block` programs), 32 files.


## `diff_coinjoin/` (O2a-CJ1)

The CoinJoin rules' seeds (`node_l1::coinjoin::seed_inputs`), written by `cargo run -p node-l1
--features oracle --example coinjoin_seeds` (node-l1 `examples/coinjoin_seeds.rs`), named by the
first 8 bytes of their SHA-256. The inputs are call bytes only, judged by the oracle when run:
every rule at every pick; promotion and demotion entries at every session denomination; sessions
(standard, promotion, demotion and final-transaction shapes, mempool inputs unlocked and locked,
missing, null and repeated-script inputs) and collaterals (accepted and refused by the mempool,
a lock time, too small and too large a fee, a fee at the 0.1 DASH bound and one duff over it, an
input coin above MAX_MONEY, a negative output, mempool inputs, a non-P2PKH output) on every network;
sessions at denomination 0, which the oracle refuses (one with an output of i64::MIN);
and a queue and three broadcasts signed by a fixed operator key (base-sdk's `BlsSecretKey`, Core's
`SignBasic`) in the hash, signature, time and structure cases, with balanced broadcasts at the
pool sizes (180, 181, 200 and 201 inputs and outputs) on every network, V24 defined and active. node-l1's `l1_coinjoin` test checks
that each file is current and runs the target on it against the in-process oracle (v24.0): none
diverges. The example replaces the directory.

## `diff_gov/` and `diff_gov_vote/` (GV1a)

The governance targets' seeds (`node_l1::gov::gov_seed_inputs`, `gov_vote_seed_inputs`), written
by `cargo run -p node-l1 --features oracle --example gov_seeds` (node-l1 `examples/gov_seeds.rs`),
named by the first 8 bytes of their SHA-256. The inputs are call bytes only, judged by the oracle
when run. `diff_gov`: every `ValidateProposal()` call of O2a-GOV's `proposals.txt` (Core's
`proposals_valid.json` / `proposals_invalid.json`, as `governance_validators_tests.cpp` drives
them) on mainnet, testnet, the fixture's regtest and a devnet named `gv1a`; node 0's five objects from O2a-GOV's
Core-produced regtest network (`dash-oracle-sys/tests/data/gov-regtest-v24.0.*`, provenance in
that directory) on the captured and the re-keyed list, with each collateral active, off the active
chain and absent, each field edited once, and Core's proposal data as object data.
`diff_gov_vote`: node 0's votes on both lists, each field edited and each signing form, clocks
around the one-hour bound, and op scripts holding the objects, replaying node 0's votes and adding
votes on a missing parent, blocks and a later time; on the re-keyed list, synced, four unparsable triggers then valid re-timed copies of the trigger (several at one height), signed by its masternode's operator key and once by another, and the proposals under each collateral mode (GV1a notes D29). The re-keyed list replaces each masternode's
voting key id and operator key with keys the harness derives from fixed bytes (`gov::voting_key`,
`gov::operator_key`) and signs the trigger and votes again (GV1a notes D17). node-l1's `l1_gov`
test checks that each file is current and runs both targets on them against the in-process oracle
(v24.0): none diverges. The example replaces the directories.

## `diff_block_value_payee/` (EV3-1)

The coinbase value and payee checks' seeds (`node_l1::payments::seed_inputs`), written by `cargo
run -p node-l1 --features oracle --example payments_seeds` (node-l1 `examples/payments_seeds.rs`),
named by the first 8 bytes of their SHA-256. The inputs are call bytes only, judged by the oracle
when run: every sample of O2a-GV's payments fixture (`dash-oracle-sys/tests/data/
payments-v24.0.json.gz`) under every flag set, with a ChainLock at and below its height; and each
edit (coinbase outputs, the payee's operator reward, payout list and shares, a ban, the trigger's
payments) at four argument pairs, synced with governance loaded, with and without V24 and the
trigger. node-l1's `l1_payments` test checks that each file is current and runs the target on it
against the in-process oracle (v24.0): none diverges. The example replaces the directory.


## `diff_credit_pool/` (EV3-2)

The credit pool step's seeds (`node_l1::credit_pool::seed_inputs`), written by `cargo run -p
node-l1 --features oracle --example credit_pool_seeds` (node-l1 `examples/credit_pool_seeds.rs`),
named by the first 8 bytes of their SHA-256. The inputs are call bytes only, judged by the oracle
when run: each credit step of O2a-GV's payments fixture (`dash-oracle-sys/tests/data/
payments-v24.0.json.gz`) in each flag state, and every edit (the previous pool, lock and unlock
outputs, payload fees, indexes and version, the CbTx balance, the block's transactions) at a few
arguments, whole-coin deltas among them; two used top indexes merging into one wrapped range
(CONS-10); and a version-2 unlock whose index is used. node-l1's `l1_credit_pool` test runs the
target on every seed against the in-process oracle (v24.0): none diverges, and each outcome
occurs. The example replaces the directory.

## `diff_mnhf_step/` (EV3-3)

The MNHF manager step's seeds (`node_l1::mnhf::seed_inputs`), written by `cargo run -p node-l1
--features oracle --example mnhf_seeds` (node-l1 `examples/mnhf_seeds.rs`), named by the first 8
bytes of their SHA-256. The inputs are call bytes only, judged by the oracle when run: every op (a
signal, a trailing byte or another transaction or payload version, another transaction type, a stage
row, a seeded tip entry below V20, each deployment window's start, timeout and `useEHF`) at a few
arguments on each V20 placement, with and without `fJustCheck`, each transaction and payload version
alone and beside a signal, a signal bit at `VERSIONBITS_NUM_BITS` (outside the domain) and the same
bit in transactions that carry no signal (compared), and the shapes of the crafted cases in
node-l1's `l1_mnhf` test (a held bit, a re-signal around its window start, the V20 boundary's cache
entry, a seeded bit no deployment signals). `l1_mnhf` runs the target on every seed against the
in-process oracle (v24.0): none diverges, and each outcome occurs. The example replaces the
directory.

## `diff_mnsync/`, `diff_netfulfilled/`, `diff_mncache/` and `diff_flatdb_load/` (BL-451b)

The seeds of SP1's four targets (`node_l1::mnsync::{mnsync,netfulfilled,mncache,flatdb}_seed_inputs`,
SP1 D24), written by `cargo run -p node-l1 --features oracle --example mnsync_seeds` (node-l1
`examples/mnsync_seeds.rs`), named by the first 8 bytes of their SHA-256. `diff_mnsync`,
`diff_netfulfilled` and `diff_mncache` hold op-script bytes only, judged by the oracle when run: on
every network (each meta-cache op on one, the four in turn), each op alone under each flag it reads (for the fulfilled requests, on each of the
eight peers (IPv4, IPv6 with `::1`, and Tor v3) after an add, then a has; for the meta cache, also after the ops that set what it
reads; for the sync, a clock step of 0, 6, 31, 899, 900 and 901 s before an unforced reset), and every op in turn (the meta cache on regtest; the sync walks to FINISHED; the fulfilled requests step to one second before the
expiry, to it and one second past it; the sync also from a start within 900 s, with an unforced reset). `diff_flatdb_load` holds every netfulfilled.dat and mncache.dat Dash Core wrote that the
tree holds, as the file on its own network (`node_l1::mnsync::core_flat_files`: SP1's dashd v24.0.0-rc.4
transcripts', the oracle-written `populated.mncache.dat`, IM1b's rc.4 and rc.3 captures and the rc.3
reference oracles'; provenance in each directory's PROVENANCE.md), and on every network, for both
files, no file and a generated store with each edit (its fulfilled requests one expired by the
load and one live); each of them loaded and, with mode bit 3 set, cleared (Core's
`LoadCache(false)`, BL-497). node-l1's `l1_mnsync` test runs each target
on every seed against the in-process oracle (v24.0): none diverges, the oracle refuses none, and
the loads reach both verdicts. The example replaces the four directories.

## `coreimport_journal/` (CH6a-2)

Written by `cargo test --manifest-path node-fuzz/Cargo.toml --lib coreimport_journal -- --ignored
write_seeds` (`src/models/coreimport_journal.rs`), from records the test builds with
dash-coreimport's own encoder; the test `seeds_are_checked_in_and_reach_each_phase` keeps the files
and this list in step. The target drives `Journal::open` over CutFs holding each input. Every
record is framed as `len ‖ header crc ‖ payload ‖ payload crc`, the header crc covering the length
and the phase byte (CH6a-2 fix r2, O2-1); the files were rewritten for that format. Fix r3 (O3-2)
made a final header torn only when all nine of its bytes are zero: `zero-head` was rewritten to
zero the whole header, and `partial-zero-head` was added; the other files are unchanged.

- `coreimport_journal/magic`: the magic only, an empty journal.
- `coreimport_journal/phase-0-intent`: through `Intent` (source binding, options, 'B', 'l', M0).
- `coreimport_journal/phase-1-staged`: through `Staged` (the method table).
- `coreimport_journal/phase-2-source-verified`: through `SourceVerified` (the M1 digest).
- `coreimport_journal/phase-3-placed`: through `Placed`.
- `coreimport_journal/phase-4-reindex-armed`: through `ReindexArmed`.
- `coreimport_journal/phase-5-reported`: through `Reported`.
- `coreimport_journal/torn-tail`: `Intent`, then a `Staged` frame missing its last 3 bytes.
- `coreimport_journal/zero-tail`: through `SourceVerified`, then 9 zero bytes.
- `coreimport_journal/bad-frame`: through `Placed`, with one bit flipped in `Staged`'s `at_ms` (payload crc fails mid-file).
- `coreimport_journal/reported-trailing`: through `Reported`, then 5 bytes of 0xff.
- `coreimport_journal/magic-prefix`: the first 4 bytes of the magic.
- `coreimport_journal/header-flip`: through `ReindexArmed`, with bit 12 of `Staged`'s length flipped.
- `coreimport_journal/zero-head`: `Intent`, then a final `Staged` frame whose 9-byte header is zero (a torn append).
- `coreimport_journal/partial-zero-head`: `Intent`, then a final `Staged` frame whose first 6 bytes are zero (corrupt: the header is only partly zero).
