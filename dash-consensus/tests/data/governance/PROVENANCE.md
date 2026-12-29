# Provenance of `dash-consensus/tests/data/governance`

Every frame in the `zmq-*` files was published by Dash Core's own ZMQ publisher (`CZMQPublishHashGovernance*` and
`CZMQPublishRawGovernance*`, v24.0.3 `src/zmq/zmqpublishnotifier.cpp:286-304`, `:457-473`) and
received by a pyzmq subscriber. Nothing was typed by hand or re-encoded: each JSON file is the
capture script's output, verbatim.

| | |
|---|---|
| dashd | the v24.0.3 release binary (`dashd --version`: `Dash Core version v24.0.3`; RPC `version` 240003, subversion `/Dash Core:24.0.3(testnode0)/`), from `contrib/setup-dashd.py`'s cache |
| Test tree | Core branch `node/func-compat-v24.0-v2403` at `1c28c430a1a7` (v24.0.3's `test/` plus the func-compat binary-selection patch), exported by `contrib/node/func-compat/func-compat.py build --pin v24.0 --wallet` |
| Nodes | all on dashd: `RDASHD_NODES` empty |
| Subscriber | pyzmq 27.1.0, libzmq 4.3.5 |
| Date | 2026-12-02, 10:31 and 10:34 UTC |

The export's `config.ini` leaves `ENABLE_ZMQ` and `USE_BDB` commented out; the captures ran with a
copy that enables both (the release binary is built with ZMQ and BDB).

## Files

| File | Script | Core flow | Frames |
|---|---|---|---|
| `zmq-interface_zmq_dash.json` | `capture/zmq_gov_capture.py` | `interface_zmq_dash.py`'s set-up and `test_governance_publishers`: one proposal, then `gobject vote-many ... funding yes` | 1 proposal (no signature), 4 votes (65-byte ECDSA, voting keys) |
| `zmq-feature_governance.json` | `capture/zmq_gov_trigger_capture.py` | `feature_governance.py`'s set-up and first superblock trigger: one proposal, `vote-many`, then the maturity window, where the masternodes create triggers and vote on them | 1 proposal, 2 triggers (96-byte BLS operator signatures), 5 ECDSA votes, 6 BLS votes (96 bytes) |

Each file's `frames` lists every frame in arrival order: `topic`, `body` (hex, as received) and
`seq` (the publisher's per-topic sequence number). A `hashgovernance*` body is `GetHash()` with its
bytes reversed (`data[31 - i] = hash.begin()[i]`), so it reads as the RPC's hash string; each one
comes just before the `rawgovernance*` frame of the same object or vote. The other keys are RPC
answers recorded for cross-checking (`gobject get`, `gobject getcurrentvotes`,
`gobject list valid triggers`).

## Commands

```bash
python3 -I contrib/node/func-compat/func-compat.py build --pin v24.0 --wallet --work <work>
sed -e 's/^#ENABLE_ZMQ=true/ENABLE_ZMQ=true/' -e 's/^#USE_BDB=true/USE_BDB=true/' \
    <work>/v24.0-wallet/src/test/config.ini > <config.ini>
RDASHD_NODES= PYTHONPATH=<work>/v24.0-wallet/src/test/functional:<dash_hash 1.5.1> \
    python3 capture/zmq_gov_capture.py --configfile=<config.ini> --legacy-wallet \
    --tmpdir=<tmp> --cachedir=<cache> --out=zmq-interface_zmq_dash.json
RDASHD_NODES= PYTHONPATH=<same> \
    python3 capture/zmq_gov_trigger_capture.py --configfile=<config.ini> --legacy-wallet \
    --tmpdir=<tmp2> --cachedir=<cache> --out=zmq-feature_governance.json
```

| File | SHA-256 |
|---|---|
| `zmq-interface_zmq_dash.json` | `fb5191fa3b2c1cc95bc9c2b6abf76fc7be7347e7cd9b3ac53566f7f13b53d59d` |
| `zmq-feature_governance.json` | `5ff1045ab9f5618bbf9868a319794bf962488896403d9f0ffcab3e2d2062c1e3` |
| `capture/zmq_gov_capture.py` | `b2abb836401c274ecdb8ed2790057fd851e0e1d689d15a1a8a6c5e4172785220` |
| `capture/zmq_gov_trigger_capture.py` | `45054f1da27735119b3d14ee7f5be94f90d0ee8bf22d9bbe7aec676f917ffb45` |
| `p2p-mainnet-votes.json` | `4026b85515024db731a1fe6d753b97ccf976a93e53e60113274f55b5e256d953` |
| `capture/p2p_votes.py` | `8ccee33f6e8885bdb71e928f5b34399957d7c3356d0125602a54160e8d675425` |

## `p2p-mainnet-votes.json`

Twelve votes on one mainnet proposal, signed by the voting keys of twelve masternodes: four yes,
four no, four abstain. `capture/p2p_votes.py` read them on 2026-12-23 from a public mainnet node
(`/Dash Core:24.0.0/`) with `govsync` and `getdata`; `vote` is the `govobjvote` payload as
received. `voting_key_id` and `pro_tx_hash` come from the same node's answer to `getmnlistd` for the
block in `tip`. The script keeps a vote only when its signature, read with the script's own
secp256k1 arithmetic over the signed message, recovers to a voting key of that list. A public block
explorer showed for all twelve that the registration `pro_tx_hash` names has the vote's masternode
outpoint as its collateral.

```bash
python3 -I capture/p2p_votes.py <node's IPv4> 9999 bf0c6bbd <tip> \
    00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6 p2p-mainnet-votes.json
```
