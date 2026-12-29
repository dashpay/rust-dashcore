# Our testnet masternodes

Scripts for several rdashd masternodes on one address, and for the 30 days in which they are judged (M7 exits 3 and 4). The steps are in the node program's `designs/RL4-testnet-masternodes.md`.

| File | Where it runs | What it does |
|---|---|---|
| `fleet.py`, `fleet.example.toml` | the masternodes' machine, as root | installs a release archive with a systemd unit for each masternode, takes the operator keys through stdin, checks, reports |
| `soak.py`, `soak.example.toml` | a machine with a synced Dash Core node (`watchquorums=1`) | takes samples, raises alarms, gives the verdict |
| `rehearse.sh`, `rehearse.py` | any Linux machine with systemd and sudo | all steps on a devnet of ten nodes in a container, about an hour |

Python 3.11 or later, no packages. The hot swap itself is `hotswap.py` of the node program (`tools/mn-hotswap`).

```bash
python3 test_fleet.py && python3 test_soak.py      # not in CI
./rehearse.sh ARCHIVE DASHD_BIN_DIR TOOLS_DIR ROOTFS OUT
```
