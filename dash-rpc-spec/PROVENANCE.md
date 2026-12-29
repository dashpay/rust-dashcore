# Provenance of dash-rpc-spec's table

`src/generated.rs` (with `CORE_VERSION`, taken from the dashd's `-version`) is generated from Dash Core v24.0.7 (tag object `c9a0fb3ac969920956c41e3377a649f825574805`,
commit `2bd3a73303ad5c34259afbc540f37671098443dd`, DEC-3159) and never edited by hand. Its header
records the inputs' hashes and the commit the dump was built from.

| Data | Source |
|---|---|
| `help` text of every command, verbatim | `help <cmd>` of a running regtest **release** dashd v24.0.7 (`dashcore-24.0.7-x86_64-linux-gnu.tar.gz` from the GitHub release, sha256 `7bf05f38125ed778b9423f8a624573e47b913f71b40680a1c8bb3a29dbd2c9a0`, checked against its sha256 in the release's `SHA256SUMS.asc`, whose signature by subkey `8D2EF4D3ED560BA7A3E1C8DE16A695332E3224B3` of `29590362EC878A81FD3C202B52527BEDABE87984` (a key in Core's `contrib/verify-commits/trusted-keys`) was checked with `gpg --verify`; dashd sha256 `bb066ae4…b6776d5e`), with a wallet loaded; sub-commands requested as two parameters (`help protx register`) |
| names, categories, arguments (aliases, types, fallbacks, `skip_type_check`, hidden), wallet gating | `generator/rpcspec_dump.cpp`, linked against dashd built from `git archive` of the v24.0.7 tag (`generator/build-core.sh`). It replays `init.cpp`'s registration with the wallet disabled and enabled and reads each command's `RPCHelpMan` through `CRPCCommand::unique_id` |
| `CONVERT_PARAMS` | `vRPCConvertParams` of the tag's `src/rpc/client.cpp` (git blob `260e3875`), in file order, `#if ENABLE_MINER` entries marked; a verbatim copy is `tests/data/client.cpp` |
| `class` | PRD §5.4 (`docs/node-program/PRD.md`), which has the same commands as v24.0.7 |
| `whitelist_name` | the name without its space, as `-rpcwhitelist` matches it (A1 §2.17) |

## Cross-checks

`generate.py emit` writes nothing unless all of these hold:

- the dump's `RPCHelpMan::ToString()` equals the live help of every command (289 of 289);
- the help of every command registered both with and without the wallet is the same in both
  modes (180 commands);
- `help dump_all_command_conversions`, recomputed from the dumped arguments, equals the live
  one with the wallet and under `-disablewallet`;
- `client.cpp`'s table equals the server's non-string arguments, with `rpc_help.py`'s filters
  (no `echojson`, no sub-commands);
- the `help` overview recomputed from the dump equals the live one in both modes (so the release
  registers no command the dump's build lacks), and `help foo` answers "unknown command";
- every command has a PRD class, and every PRD row names a command;
- no handler is registered under two names (the table's `help()` relies on it).

`tests/dashd_help.rs` repeats the comparison against a live dashd on every test run: `help`, `help foo`
and `help <cmd>` for all 289 commands with the wallet (291 outputs) and again under
`-disablewallet` (291, wallet-only commands answering "unknown command"), both argument maps, and the
client/server conversion check. `tests/table.rs` compares `CONVERT_PARAMS` with
`tests/data/client.cpp` entry by entry.

## Regenerating

See `generator/README.md`. In short:

```bash
# 1. Build the tag (writes <out>/core; ~30 min)
bash dash-rpc-spec/generator/build-core.sh ~/workspace/dash v24.0.7 /work/scratch/<slug>/core-build
# 2. The release dashd, checked against its sha256 in SHA256SUMS.asc
DASHVERSION=24.0.7 python3 contrib/setup-dashd.py
# 3. Dump, capture (regtest dashd on a free RPC port, or --rpcport N), emit, rustfmt
TMPDIR=/dev/shm/<slug> python3 -I dash-rpc-spec/generator/generate.py regenerate \
    /work/scratch/<slug>/core-build/core ~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd
```

Regeneration from the same inputs is byte-identical.
