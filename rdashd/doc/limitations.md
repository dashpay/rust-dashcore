# Limitations

This page is for operators coming from Dash Core v24. rdashd follows its rules, P2P protocol, RPC
replies and options except as below. Where rdashd does the same thing in another way, for instance another
error text or log line, is in [differences.md](differences.md).

## Not there yet

| What | What happens |
|---|---|
| Wallets | Off by default except on regtest, and new: [configure.md](configure.md#wallets) says how to turn them on and what they can't do yet. With `keypool` above about 2,000,000 `migratewallet` fails, and the old wallet stays as it was |
| CoinJoin | New: a wallet can mix, and the commands answer as Dash Core's, but no rdashd wallet has mixed on testnet or mainnet yet. With `spv` there is no mixing, and the CoinJoin options are ignored |
| Masternodes on mainnet | `masternodeblsprivkey` is refused there. See [masternode.md](masternode.md) |
| Linux on aarch64 with glibc before 2.34 (Debian 11, Ubuntu 20.04) | The release doesn't start there. Dash Core's needs only glibc 2.30 |
| macOS | No release archives |
| Windows | No release archives, and [less is tested](#on-windows) |

With `masternodeblsprivkey` on mainnet, the start ends before it opens the chain, with
`Error: -masternodeblsprivkey is not supported by rdashd yet (DK1).`

## On Windows

Every change is checked to build for 64-bit Windows, and a smoke test runs beside Dash Core's own
release: sync, stop, a killed process, the start after it and the import of a wallet. The full
test suite runs on Linux only. What is missing there:

| What | What happens |
|---|---|
| Flushing the directory of the block files | Left to NTFS, as in Dash Core for Windows. The files themselves are flushed |
| A wallet whose path is longer than about 250 characters | It can't be opened or written, as in Dash Core for Windows. Use a shorter `-walletdir` |
| A wallet or a backup on a network share | It works, but a share can't flush a directory: when the server crashes, a file that was removed a moment before can come back. Tried on a share of a Windows system only, not on Samba |
| A wallet or a backup on FAT32 or exFAT | These drives have no access lists: whoever can use the drive can read the file |
| `-importcoredatadir=\\server\share`, when a `dash.conf` is there | The start fails. Give the share a drive letter and use that |
| Unix sockets, for `-proxy` and `-onion` | Not supported, as in Dash Core for Windows |
| Hidden passphrases of `rdash-wallet` | Paste with a click of the right mouse button, not with Ctrl-V. A passphrase that isn't valid Unicode can't be given |

## Different on purpose

- The data directory is rdashd's own (`~/.rdashcore`). Neither program can run on the other's: [migrate.md](migrate.md) says how to move.
- The databases have a format version. A release refuses one it doesn't know:
  [upgrade.md](upgrade.md).
- After a failed write to the disk, rdashd stops and doesn't try the same data again.
- `rdashd -spv` adds an SPV mode that Dash Core doesn't have: [spv.md](spv.md). Its wallets scan in the
  background: after an import or `rescanblockchain`, balances can be incomplete until `getwalletinfo` shows
  `scanning` as `false`. It also shows a scan for a moment after each new block.
