# GV1b R3-offset recording from release dashd v24.0.7

`Dash Core version v24.0.7`, binary SHA256 `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e`, acquired with
`DASHVERSION=24.0.7 python3 -I contrib/setup-dashd.py`. Recorded with
`python3 -I contrib/node/gv1b-transcripts/capture.py --dashd <dashd> --out
dashd-governance/tests/fixtures/dashd-v24.0.7 R3-offset`, replaying
`../dashd-v24.0.0/bootstrap.json.gz` (see that directory's `PROVENANCE.md`).

`R3-offset` observes a +600 adjusted offset from four distinct outbound
loopback peers, an orphan vote, then its parent 300 s later: after the
vote's adjusted deadline and before its local one, with no scheduler cleanup
in between. v24.0.7 sets an orphan's expiry and compares it on the local
clock, so the vote is applied and relayed.

## Artifacts

| File | Bytes | SHA256 |
|---|---:|---|
| `R3-offset.txt` | 17805 | `fa123667e5e45044861b0bb209e5a20ab1e0b26cdf3740b451585c8df8ae8bcd` |
