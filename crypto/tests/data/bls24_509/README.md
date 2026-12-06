# BLS24-509 test data

Everything here is written by one reference script: an implementation of the curve and of the signatures in plain Python integers, which shares no code with any library.

- `vectors/` is the vector suite `bls24-509`, format 1, unchanged. `MANIFEST.json` has the SHA-256 of every file and of the script that wrote them (`generator_sha256`). The tests write every file and the manifest again from the inputs alone and compare the bytes and the manifest's SHA-256. To update the suite, replace the whole directory and that hash in `suite.rs`.
- `bls24_vectors.json` is an earlier single file by the same script, listed in the manifest under `other_files`. Beyond the suite it has Dash Core's signed messages as bytes.
- `differential.json` is what the script computes for random inputs: points times numbers, the message mapping, signatures, proofs of possession over a 32-byte `m_pop`, pairing values, decoding and threshold recovery. `python3 differential.py <directory of reference.py> > differential.json` writes it again. The inputs come from a fixed seed, so the output changes only when the script does, and it records the SHA-256 of the script it ran.
