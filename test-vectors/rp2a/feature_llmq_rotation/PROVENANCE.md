# RP2a observer goldens: `feature_llmq_rotation`

Dash Core v24.0.7's replies to the evo DIFF tests' calls on `feature_llmq_rotation`, recorded by `golden::record_goldens` in `rdashd/tests/rpc_diff_evo/golden.rs` (its module docs give the format and the comparison kinds) while each test compared dashd with rdashd live.

| | |
|---|---|
| Recorded | 2026-12-18T04:02:28Z |
| Command | `cargo test -p rdashd --test rpc_diff_evo -- --ignored --exact golden::record_goldens` |
| dashd | `~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd` (`contrib/setup-dashd.py`), sha256 `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e` |
| Chain | `test-vectors/statedigest/regtest-v24/feature_llmq_rotation/node0/blocks.dat.zst`, by `submitblock` |
| Node args | `-datadir=<tmp> -regtest -printtoconsole=0 -listen=0 -rpcport=<free> -rpcuser=u -rpcpassword=p`, dashd also `-disablewallet`, then the section's args |
| Peers | none: `-listen=0`, no `-connect` or `-addnode`, and regtest has no seeds |
| `replies.jsonl.zst` sha256 | `d4266a231e8d1d0356e829946c9e511d653e74eed8977447317ac26271062f22` |
| Calls | 4472 in 6 sections |

## Sections

| # | Test | Section args | Mock time | Calls | Internal bugs |
|---|---|---|---|---|---|
| 0 | `protx_diff_rotation_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0` | not set | 1365 | 0 |
| 1 | `quorum_rotation_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0` | not set | 1278 | 0 |
| 2 | `quorum_rotation_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0 -deprecatedrpc=permissive_bool -deprecatedrpc=service` | not set | 573 | 0 |
| 3 | `quorum_dkginfo_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0 -watchquorums` | not set | 608 | 0 |
| 4 | `quorum_dkginfo_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0` | not set | 5 | 0 |
| 5 | `quorum_rotationinfo_matches_dashd` | `-llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -vbparams=testdummy:999999999999:999999999999 -dip3params=2:2 -testactivationheight=v20@300 -testactivationheight=mn_rr@300 -txindex=0` | not set | 643 | 0 |

The `protx list/info/listdiff` pairs pin the mock time to 1767225600 once the chain is replayed, so `metaInfo` and its `*Elapsed` fields are fixed; the other pairs compare no reply that reads the clock.
