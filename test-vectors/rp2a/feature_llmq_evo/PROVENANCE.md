# RP2a observer goldens: `feature_llmq_evo`

Dash Core v24.0.7's replies to the evo DIFF tests' calls on `feature_llmq_evo`, recorded by `golden::record_goldens` in `rdashd/tests/rpc_diff_evo/golden.rs` (its module docs give the format and the comparison kinds) while each test compared dashd with rdashd live.

| | |
|---|---|
| Recorded | 2026-12-16T02:54:56Z |
| Command | `cargo test -p rdashd --test rpc_diff_evo -- --ignored --exact golden::record_goldens` |
| dashd | `~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd` (`contrib/setup-dashd.py`), sha256 `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e` |
| Chain | `test-vectors/statedigest/regtest-v24/feature_llmq_evo/node0/blocks.dat.zst`, by `submitblock` |
| Node args | `-datadir=<tmp> -regtest -printtoconsole=0 -listen=0 -rpcport=<free> -rpcuser=u -rpcpassword=p`, dashd also `-disablewallet`, then the section's args |
| Peers | none: `-listen=0`, no `-connect` or `-addnode`, and regtest has no seeds |
| `replies.jsonl.zst` sha256 | `8b7486db75df8dfbfd30b3cc53bcd5ad7748b8eb501eb463731a821a8a624296` |
| Calls | 6797 in 7 sections |

## Sections

| # | Test | Section args | Mock time | Calls | Internal bugs |
|---|---|---|---|---|---|
| 0 | `protx_diff_evo_matches_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0 -deprecatedrpc=service` | not set | 1122 | 0 |
| 1 | `protx_diff_evo_matches_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0` | not set | 1113 | 0 |
| 2 | `protx_list_info_listdiff_evo_match_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0` | `[1767225600]` pinned after the replay | 1619 | 0 |
| 3 | `protx_list_info_listdiff_evo_match_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0 -deprecatedrpc=service` | `[1767225600]` pinned after the replay | 1619 | 0 |
| 4 | `masternode_list_evo_matches_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0` | not set | 459 | 0 |
| 5 | `masternode_list_evo_matches_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320 -txindex=0 -deprecatedrpc=service` | not set | 459 | 0 |
| 6 | `masternode_payments_evo_matches_dashd` | `-dip3params=2:2 -testactivationheight=v20@100 -testactivationheight=mn_rr@320` | not set | 406 | 0 |

The `protx list/info/listdiff` pairs pin the mock time to 1767225600 once the chain is replayed, so `metaInfo` and its `*Elapsed` fields are fixed; the other pairs compare no reply that reads the clock.
