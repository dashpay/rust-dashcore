# dashd.json

Written by `capture.py` with the dashd of the Dash Core v24.0.7 release (its SHA-256 is the `dashd`
field) on a new regtest chain without peers. `capture.py` says how to run it.

- The mnemonic and its passphrase are a test vector of Core's `src/test/data/bip39_vectors.json`.
  `seed` is their BIP39 seed.
- The secret keys that `imports` gives to dashd are the SHA-256 of tags in `capture.py`. Those of
  `watch` never reach dashd.
- The keys of `loose` were random. Only addresses of them are recorded.

No key here was ever used outside such a chain. Two runs differ in the addresses of `loose` and in the
one `imports` makes last.
