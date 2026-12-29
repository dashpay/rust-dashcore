# RP2a observer goldens: `feature_llmq_simplepose`

Dash Core v24.0.7's replies to the evo DIFF tests' calls on `feature_llmq_simplepose`, recorded by `golden::record_goldens` in `rdashd/tests/rpc_diff_evo/golden.rs` (its module docs give the format and the comparison kinds) while each test compared dashd with rdashd live.

| | |
|---|---|
| Recorded | 2026-12-16T02:54:56Z |
| Command | `cargo test -p rdashd --test rpc_diff_evo -- --ignored --exact golden::record_goldens` |
| dashd | `~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd` (`contrib/setup-dashd.py`), sha256 `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e` |
| Chain | `test-vectors/statedigest/regtest-v24/feature_llmq_simplepose/node0/blocks.dat.zst`, by `submitblock` |
| Node args | `-datadir=<tmp> -regtest -printtoconsole=0 -listen=0 -rpcport=<free> -rpcuser=u -rpcpassword=p`, dashd also `-disablewallet`, then the section's args |
| Peers | none: `-listen=0`, no `-connect` or `-addnode`, and regtest has no seeds |
| `replies.jsonl.zst` sha256 | `646b0a9960426eb0bc42e0fc4853df5cb3db87b2de48ad8e02f237315ba32d72` |
| Calls | 4505 in 4 sections |

## Sections

| # | Test | Section args | Mock time | Calls | Internal bugs |
|---|---|---|---|---|---|
| 0 | `quorum_simplepose_matches_dashd` | `-llmqtestinstantsendparams=5:3 -llmqtestparams=5:3 -llmqtestplatformparams=5:3 -dip3params=2:2 -testactivationheight=v20@9999 -testactivationheight=mn_rr@9999 -txindex=0` | not set | 2045 | 0 |
| 1 | `quorum_simplepose_matches_dashd` | `-llmqtestinstantsendparams=5:3 -llmqtestparams=5:3 -llmqtestplatformparams=5:3 -dip3params=2:2 -testactivationheight=v20@9999 -testactivationheight=mn_rr@9999 -txindex=0 -deprecatedrpc=permissive_bool -deprecatedrpc=service` | not set | 970 | 0 |
| 2 | `masternode_list_pose_bans_match_dashd` | `-llmqtestinstantsendparams=5:3 -llmqtestparams=5:3 -llmqtestplatformparams=5:3 -dip3params=2:2 -testactivationheight=v20@9999 -testactivationheight=mn_rr@9999 -txindex=0` | not set | 859 | 0 |
| 3 | `masternode_payments_simplepose_matches_dashd` | `-llmqtestinstantsendparams=5:3 -llmqtestparams=5:3 -llmqtestplatformparams=5:3 -dip3params=2:2 -testactivationheight=v20@9999 -testactivationheight=mn_rr@9999` | not set | 631 | 0 |

The `protx list/info/listdiff` pairs pin the mock time to 1767225600 once the chain is replayed, so `metaInfo` and its `*Elapsed` fields are fixed; the other pairs compare no reply that reads the clock.
