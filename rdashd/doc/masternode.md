# Running a masternode

rdashd runs a masternode on testnet, devnets and regtest. On mainnet it refuses `masternodeblsprivkey`.

rdashd is the operator's node: it needs the operator key and nothing else. The collateral, and the
owner, voting and payout keys, stay in a Dash Core wallet, which also sends the registration.

The `rdash-cli` commands below ask the service that [install.md](install.md) sets up:

```bash
alias rdash-cli='sudo -u rdashd rdash-cli -conf=/etc/rdashd/dash.conf -datadir=/var/lib/rdashd'
```

## Set up

1. Let rdashd sync, with `testnet=1` in its `dash.conf`, the default `txindex=1` and no `prune`. Its P2P
   port must be reachable at a public IPv4 address (19999 on testnet).
2. Make the operator key, or take the one [of your recovery phrase](#keys-from-a-recovery-phrase):

   ```bash
   rdash-cli bls generate
   ```

   Keep `secret` for step 4. `public` is the operator public key.
3. In the Dash Core wallet that holds the collateral and the fee, register it:

   ```bash
   dash-cli -testnet protx register_fund "<collateral address>" '["<public IP>:19999"]' \
     "<owner address>" "<operator public key>" "<voting address>" 0 "<payout address>" "<funded address>"
   ```

   Use new addresses for the first, the owner, the voting and the payout address. This sends 1000
   tDASH to the collateral address. It prints the ProTx hash.
4. Add to rdashd's `dash.conf`, readable by the service's user only, and restart rdashd:

   ```ini
   testnet=1
   masternodeblsprivkey=<secret>

   [test]
   externalip=<public IP>
   ```

5. After the registration has confirmed:

   ```bash
   rdash-cli masternode status
   ```

   `"state": "READY"` is what you want. `WAITING_FOR_PROTX` means that no confirmed registration has
   this operator key.

`rdash-cli protx info <ProTx hash>` shows the same node from the network's side:
`PoSePenalty` should stay 0 and `PoSeBanHeight` -1.

## Keys from a recovery phrase

The keys of a masternode can come from the recovery phrase of a wallet, as in Dash Wallet for Android and
iOS, which have the same ones at the same index. Do this on the computer that keeps your wallet, not on
the masternode. For a phrase of a phone, make a wallet of it first; it is asked for:

```bash
rdash-wallet -testnet -wallet=masternode -encrypt import-mnemonic
rdash-wallet -testnet -wallet=masternode masternodekeys
```

This prints the owner and voting address, the operator's public key and the Platform node ID for a
registration, at index 0. A registration takes the first operator public key; the legacy one is the same
key as older tools show it. `masternodekeys 1` has the next set. No set is marked as used, so note which
masternode has which index. With `-showsecrets` the secret keys are printed too:

| Key | Where it goes |
| --- | --- |
| Operator | rdashd's `dash.conf` on the masternode, as `masternodeblsprivkey` |
| Platform node, for an Evo masternode | Tenderdash's `node_key.json` on the masternode, from the line that names this file |
| Voting | the wallet that votes |
| Owner | stays in your wallet. **It never belongs on the masternode's machine** |

## Swapping with dashd

A masternode is its operator key and its address, so a dashd masternode can move to rdashd and back
with no new registration: stop the one, wait until it has exited, start the other with the same
`masternodeblsprivkey` and `externalip`. **Never run both at once.** Two nodes with one key can contradict
each other in quorum sessions, and that can get the masternode banned.

To keep the switch short, let rdashd sync first while dashd goes on, on other ports and without
`masternodeblsprivkey`.

The new node starts without the masternode's key shares of the active quorums. Once it has synced and a
block arrives, it asks the other quorum members for them; you don't have to do anything. Until a share
is back, the masternode signs nothing for that quorum and the other members sign without it, which costs
no PoSe score. On a small regtest network this took less than a minute; on testnet, allow several
minutes. The same happens when dashd takes over again, for the quorums formed since it stopped.

## Maintenance

`protx update_service`, `update_registrar` and `revoke` need a wallet, which a masternode can't have, so
send them from the Dash Core wallet. If the masternode was banned, `protx update_service` from there
revives it.

## When rdashd stops signing

If rdashd finds that it disagrees with the ChainLocked chain, its masternode signs for no quorum and
casts no automatic governance vote, because either could then be for the wrong chain. It also proposes
no superblock. Votes you cast yourself still count, and it stays in its quorums' key generation, so this
alone costs no PoSe score. `alertnotify` runs, `rdash-cli getblockchaininfo` says so in `warnings`,
and a marker file `latch-<number>-<episode>.json` with evidence beside it appears in `divergence/` under
the network's data directory (`/var/lib/rdashd/testnet3/divergence`), which rdashd makes when this
first happens.

While a marker isn't acknowledged, rdashd also starts without signing, an old marker after an upgrade
included. It repeats the warning then, but doesn't run `alertnotify`. If the warning ends with
`(latch not persisted)`, rdashd couldn't write the marker and would sign again after a restart: take
`masternodeblsprivkey` out of `dash.conf` before you restart it, until step 2 succeeds.

1. Report it with the contents of `divergence/`, and install the release that fixes the cause. Until
   then you can [swap the masternode to dashd](#swapping-with-dashd).
2. Check that the node follows the ChainLocked chain again. Both commands must print the same hash:

   ```bash
   rdash-cli getbestchainlock
   rdash-cli getblockhash <the height it prints>
   ```

3. Acknowledge each marker with an empty file of the same name ending in `.ack`, and restart rdashd:

   ```bash
   sudo -u rdashd touch /var/lib/rdashd/testnet3/divergence/latch-<number>-<episode>.ack
   ```

   If the warning says `(unreadable)`, the log names what rdashd couldn't read. Make `divergence/`
   readable for the `rdashd` user (mount its volume first if it is a link to one), and move a file
   whose name doesn't have the form above out of it.

4. The warning is gone from `getblockchaininfo`, and the masternode signs again. If rdashd still
   disagrees with the ChainLocked chain, it warns and stops again.
