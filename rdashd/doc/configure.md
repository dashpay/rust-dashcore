# Configuring rdashd

Settings go in `dash.conf` or on the command line, as for `dashd`: `rdashd -help` lists them. An option
rdashd doesn't support stops the start with an error that names it.

```ini
# testnet=1
dbcache=4096

[test]
rpcport=21998
```

`port`, `rpcport`, `bind` and `rpcbind` belong to one network: before any section they apply to
mainnet only.

## RPC access

A user who can read the `.cookie` file in the network's data directory needs no password: `rdash-cli`
finds it with the same `-datadir`. For another program, add a line made by Dash Core's
`share/rpcauth/rpcauth.py`:

```ini
rpcauth=<user>:<salt>$<hash>
rpcwhitelist=<user>:getblockcount,getblock
```

RPC listens on the local machine only, unless you set both `rpcbind` and `rpcallowip`. It isn't
encrypted, so don't expose it to a network you don't trust.

## Disk use

A full mainnet node keeps every block, and `txindex` is on by default. To keep recent blocks only:

```ini
prune=2000
```

The value is in MiB. This also turns off `txindex` and governance. A pruned node can't be a masternode.

`blocksdir=<directory>` keeps the block files, most of the space, on another disk. Create the directory
for the user `rdashd` first, outside `/home`. To move the blocks of a node that has some, stop it and
move its `blocks` directory there (for testnet, to `testnet3/blocks` in the new directory). Give each
node a directory of its own: like Dash Core, rdashd writes over block files that another node left.

## Wallets

rdashd starts without wallets, except on regtest, and the wallet RPCs answer `Method not found`. This turns
them on:

```ini
disablewallet=0
```

`rdash-cli createwallet <name>` then makes a descriptor wallet, `backupwallet <file>` saves a copy and
`restorewallet <name> <file>` opens one. With more than one wallet loaded, name it:
`rdash-cli -rpcwallet=<name> getnewaddress`.

As in Dash Core, a payment can get a txid and still be refused by the mempool, for instance when another
transaction there spends one of its coins already. It then stays in the wallet as unconfirmed, and all
its coins are tied up, the good ones too. `getmempoolentry <txid>` answers `Transaction not in mempool`.
To free the coins:

```sh
rdash-cli -rpcwallet=<name> abandontransaction <txid>
```

They're also free again when the other transaction gets into a block after that.

A new wallet isn't encrypted: whoever can read `wallet.dat` or a backup of it can spend the coins. These
encrypt it, and later unlock it for 60 seconds. Both read the passphrase from the terminal, which keeps it
out of the shell's history. The first shows it as you type; press Enter and then Ctrl-D after it:

```sh
rdash-cli -rpcwallet=<name> -stdin encryptwallet
rdash-cli -rpcwallet=<name> -stdinwalletpassphrase walletpassphrase 60
```

A legacy wallet needs three options:
`rdash-cli -named createwallet wallet_name=<name> descriptors=false load_on_startup=true`.

If a wallet no longer loads or unlocks, restore a backup. As long as `dash.conf` (`wallet=`) or
`settings.json` names a damaged wallet, the node doesn't start: take the name out. Without a backup, stop the
node, copy the damaged wallet, and let `rdash-wallet` make a new wallet of the keys that can still be read:

```sh
sudo cp -a /var/lib/rdashd/wallets/<name> /root/
sudo rdash-wallet -datadir=/var/lib/rdashd -wallet=<name> recover <new-name>
sudo chown -R rdashd:rdashd /var/lib/rdashd
```

`recover` asks for the damaged wallet's passphrase (press Enter if it has none), gives the new wallet the
same one, and warns of what it leaves out. Start the node; `rdash-cli loadwallet <new-name> true` loads the
wallet, now and at each start, and finds its coins on the chain. A pruned node can't do that.
The copy in `/root` has the wallet's keys in it: delete it once the new wallet shows its coins.

Dash Core's `dash-wallet salvage` is for Berkeley DB files. rdashd has none, so `rdash-wallet salvage` is
refused.

The wallets are new. rdashd can't open a Dash Core `wallet.dat`; `rdash-wallet`
[imports it](migrate.md#wallets).

Mixing with CoinJoin is newer still: try it on testnet first. `rdash-cli -rpcwallet=<name> coinjoin start`
starts it, or `coinjoinautostart=1` with the node, and `enablecoinjoin=0` turns it off, as in Dash Core. A
legacy wallet that mixes needs its automatic backups (`createwalletbackups`, 10 by default): with
`createwalletbackups=0` mixing stops, and after a failed backup no new round starts.

Keep funds that matter in Dash Core for now. A node with `masternodeblsprivkey` can't have wallets, as in
Dash Core.

## Logs

`debug.log` is in the network's data directory. `debug=<category>` adds detail; `rdash-cli logging`
changes it while the node runs. After rotating the file, `sudo systemctl reload rdashd` (or SIGHUP)
makes rdashd open a new one.

## Beside dashd

Both use the same ports by default. [The rdashd README](../README.md#running-beside-dashd-or-dash-qt)
says which settings to change.
