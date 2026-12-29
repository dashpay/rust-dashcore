# UniValue verdicts

`cases.txt` holds what the UniValue of Dash Core v24.0.7 says about 2,884 `settings.json` documents,
one `document<TAB>verdict` a line. `scripts/univalue-capture.py` made it from Core's sources at that
tag (its header has the command; seed 1) and `scripts/univalue-judge.cpp` defines the verdicts:
`empty`, `refused` or the value tree, where a number carries what `getInt<int>` and
`getInt<int64_t>` return (`-`: they throw). Bytes outside `!` to `~`, and `%`, are written `%XX`, and `)` in a
verdict's strings.
