Wallet files (`Wallet::to_bytes`) with accounts that not every build can have. The test
`files_with_accounts_are_the_stored_ones` in `src/wallet/file.rs` makes the same bytes, and writes
them with `WRITE_LAYOUTS=1`. `dashd-wallet` reads them in builds with and without `bls` and `eddsa`.

- `contact.bin`: the receiving account of a contact, in the layout of a build with neither feature
- `operator.bin`: an operator account and two of a contact, in the layout of a build with `bls`
- `both.bin`: a platform account too, in the layout that every build writes now

The recovery phrase is the well-known "abandon … about".
