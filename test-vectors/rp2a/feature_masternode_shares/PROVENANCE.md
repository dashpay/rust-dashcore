# RP2a observer goldens: `feature_masternode_shares`

Dash Core v24.0.7's replies to the evo DIFF tests' calls on `feature_masternode_shares`, recorded by `golden::record_goldens` in `rdashd/tests/rpc_diff_evo/golden.rs` (its module docs give the format and the comparison kinds) while each test compared dashd with rdashd live.

| | |
|---|---|
| Recorded | 2026-12-16T02:54:56Z |
| Command | `cargo test -p rdashd --test rpc_diff_evo -- --ignored --exact golden::record_goldens` |
| dashd | `~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd` (`contrib/setup-dashd.py`), sha256 `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e` |
| Chain | `test-vectors/statedigest/regtest-v24/feature_masternode_shares/node0/blocks.dat.zst`, by `submitblock` |
| Node args | `-datadir=<tmp> -regtest -printtoconsole=0 -listen=0 -rpcport=<free> -rpcuser=u -rpcpassword=p`, dashd also `-disablewallet`, then the section's args |
| Peers | none: `-listen=0`, no `-connect` or `-addnode`, and regtest has no seeds |
| `replies.jsonl.zst` sha256 | `43631b6e8e2aee0b73c557236b74dce3e8c6ca3dacf5241c84edaf122e3251b4` |
| Calls | 18287 in 4 sections |

## Sections

| # | Test | Section args | Mock time | Calls | Internal bugs |
|---|---|---|---|---|---|
| 0 | `protx_diff_shares_match_dashd` | `-vbparams=v24:0:999999999999:250:10:8:6:5:0 -vbparams=evo_shares:0:999999999999:2000:10:8:6:5:0 -dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@100 -txindex=0` | not set | 6090 | 0 |
| 1 | `protx_list_info_listdiff_shares_match_dashd` | `-vbparams=v24:0:999999999999:250:10:8:6:5:0 -vbparams=evo_shares:0:999999999999:2000:10:8:6:5:0 -dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@100 -txindex=0` | `[1767225600]` pinned after the replay | 7965 | 18 |
| 2 | `masternode_list_shares_matches_dashd` | `-vbparams=v24:0:999999999999:250:10:8:6:5:0 -vbparams=evo_shares:0:999999999999:2000:10:8:6:5:0 -dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@100 -txindex=0` | not set | 2137 | 0 |
| 3 | `masternode_payments_shares_matches_dashd` | `-vbparams=v24:0:999999999999:250:10:8:6:5:0 -vbparams=evo_shares:0:999999999999:2000:10:8:6:5:0 -dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@100` | not set | 2095 | 0 |

The `protx list/info/listdiff` pairs pin the mock time to 1767225600 once the chain is replayed, so `metaInfo` and its `*Elapsed` fields are fixed; the other pairs compare no reply that reads the clock.
