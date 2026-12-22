# `warnings` recordings

The `result` of `getblockchaininfo`, `getnetworkinfo` and `getmininginfo`, one key per call, from
throwaway regtest nodes:

| Directory | Binary |
|---|---|
| `v24.0.7` | `dashd` from the release archive `dashcore-24.0.7-x86_64-linux-gnu.tar.gz` (SHA-256 `7bf05f38125ed778b9423f8a624573e47b913f71b40680a1c8bb3a29dbd2c9a0`) |
| `develop` | `dashd` built from dashpay/dash `5c0c1da2515010829cfdeb60a79b2ea005c15f15` (`v24.1.0-rc.1-314-g5c0c1da25150`) |

Both ran with `-regtest -listen=0` and no `-deprecatedrpc`, and mined 10 blocks.

| File | State of the node |
|---|---|
| `none.json` | No active warning. A development build always warns that it is a pre-release, so for this file `src/warnings.cpp` was compiled with `CLIENT_VERSION_IS_RELEASE` set to `true`, as in a release. The `c0c88b7a228f` in its `buildversion` is an unpublished commit that differs from the one above only in release notes |
| `new_wallet.json` | After `createwallet`, which adds a warning to encrypt the wallet. `develop` also has its pre-release warning |
