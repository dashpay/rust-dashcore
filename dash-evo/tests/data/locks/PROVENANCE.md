# Provenance of `dash-evo/tests/data/locks`

Every frame here was published by Dash Core's own ZMQ publisher (`CZMQPublishHashChainLockNotifier`,
`CZMQPublishRawChainLockSigNotifier`, `CZMQPublishHashTransactionLockNotifier`,
`CZMQPublishRawTransactionLockSigNotifier`, `CZMQPublishHashRecoveredSigNotifier` and
`CZMQPublishRawRecoveredSigNotifier`, v24.0.3 `src/zmq/zmqpublishnotifier.cpp:255-263`, `:276-284`,
`:319-326`, `:366-386`, `:447-455`, `:485-493`) and received by a pyzmq subscriber. Nothing was
typed by hand or re-encoded: the JSON file is the capture script's output, verbatim.

| | |
|---|---|
| dashd | the v24.0.3 release binary (`dashd --version`: `Dash Core version v24.0.3`; RPC `version` 240003, subversion `/Dash Core:24.0.3(testnode0)/`), from `contrib/setup-dashd.py`'s cache |
| Test tree | Core branch `node/func-compat-v24.0-v2403` at `293e30c4c021` (v24.0.3's `test/` plus the func-compat binary-selection patch), exported by `contrib/node/func-compat/func-compat.py build --pin v24.0 --wallet` |
| Nodes | all on dashd: `RDASHD_NODES` empty; node 0 publishes every Dash topic and runs with `-watchquorums` |
| Subscriber | pyzmq 27.1.0, libzmq 4.3.5 |
| Date | 2026-12-02, 18:05 UTC (PRNG seed 4439823608562532321) |

The export's `config.ini` leaves `ENABLE_ZMQ` and `USE_BDB` commented out; the capture ran with a
copy that enables both (the release binary is built with ZMQ and BDB).

## Files

| File | Script | Core flow | Frames |
|---|---|---|---|
| `zmq-interface_zmq_dash.json` | `capture/zmq_lock_capture.py` | `interface_zmq_dash.py`'s set-up, then the steps of `test_chainlock_publishers` and `test_recovered_signature_publishers` (one block and its ChainLock; one `quorum sign` request) and the first step of `test_instantsend_publishers` (one transaction and its InstantSend lock) | 1 `hashchainlock` and 1 `rawchainlocksig` (block at height 237, then the `clsig`); 1 `hashtxlock` and 1 `rawtxlocksig` (transaction, then the `isdlock`); 4 `hashrecoveredsig` and 4 `rawrecoveredsig` (the ChainLock's, the signing request's, and two of LLMQ type 103 for the InstantSend lock: its input's and the lock's own) |

`frames` lists every frame in arrival order: `topic`, `body` (hex, as received) and `seq` (the
publisher's per-topic sequence number). A hash topic's body is the hash with its bytes reversed
(`data[31 - i] = hash.begin()[i]`), so it reads as the RPC's hash string; each one carries the same
sequence number as the raw frame of the same notification. The other keys are RPC answers recorded
for cross-checking: `getbestchainlock` and the locked block's `getblock <hash> 0`; `quorum getrecsig`
for the ChainLock's and the signing request's recovered signatures; the locked transaction's hex
and `getislocks`; and `getdeploymentinfo`'s `v19` entry (buried at height 1, so every signature is
in the basic scheme).

## Command

```bash
python3 -I contrib/node/func-compat/func-compat.py build --pin v24.0 --wallet --work <work>
sed -e 's/^#ENABLE_ZMQ=true/ENABLE_ZMQ=true/' -e 's/^#USE_BDB=true/USE_BDB=true/' \
    <work>/v24.0-wallet/src/test/config.ini > <config.ini>
RDASHD_NODES= PYTHONPATH=<work>/v24.0-wallet/src/test/functional:<dash_hash 1.5.1> \
    python3 capture/zmq_lock_capture.py --configfile=<config.ini> --legacy-wallet \
    --tmpdir=<tmp> --cachedir=<cache> --out=zmq-interface_zmq_dash.json
```

| File | SHA-256 |
|---|---|
| `zmq-interface_zmq_dash.json` | `60abe050197843c1eb68dffd0fb97f761a2472ea74390c9497f446b0692e37b2` |
| `capture/zmq_lock_capture.py` | `7c57cb10720fcb6fa36da6b679512394b057ab91674fd43a9bacc51f1f31575c` |
