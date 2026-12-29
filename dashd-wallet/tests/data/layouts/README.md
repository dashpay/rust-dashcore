One regtest wallet, written by builds of three kinds. They differ in the last bytes of the key
record (the row in `keystore`), where older builds left out the places of accounts that they could
not have:

- `neither.dat`: a build of key-wallet without its features `bls` and `eddsa` (`rdashd` on its own)
- `bls.dat`: a build with `bls` alone
- `both.dat`: a build with both (`rdash-wallet`). Every build writes this layout now.

They are descriptor wallets with the recovery phrase "legal winner thank year wave sausage worth
useful legal winner thank yellow", a key pool of 1 and the address of index 0 given out under the
label "a label". Those named `-encrypted` have the passphrase "pass". The files were made by
release builds from before the record had one layout, and then made smaller with `VACUUM` at a page
size of 512; `bls*.dat` are `neither*.dat` with the row that a `bls` build wrote.
