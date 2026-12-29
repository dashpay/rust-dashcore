# An evonode under dashmate

dashmate runs Dash Core as one of an evonode's services. This page puts rdashd in its place on a running
testnet evonode, without a new download, and takes it out again. The registration, the operator key and
dashmate's settings stay as they are. On mainnet rdashd refuses `masternodeblsprivkey`.

dashd keeps its data in `.dashcore` in Core's Docker volume. The image gives rdashd a directory of its own
beside it, `.rdashcore`, and never writes to dashd's. The import is the one of
[migrate.md](migrate.md#from-dash-core-to-rdashd): it checks every block, so it takes about as long as a
`-reindex`.

**Space.** Until the end the volume holds dashd's directory, a copy of it and rdashd's; after step 7 it holds
dashd's and rdashd's, for as long as you want a way back. Each is about as big as dashd's: 7 GiB on testnet in
December 2026. So have 14 GiB free for the switch, of which 7 GiB stay in use. On btrfs and XFS the three share
their block files, and 3 GiB free are enough. To see the size of yours, with `$volume` from step 1:

```bash
docker run --rm --network none -v "$volume:/home/dash" --entrypoint du rdashd:local -sh /home/dash/.dashcore
df -h "$(docker info -f '{{.DockerRootDir}}')"
```

Build the image on the evonode's host, or load it there, as
[its README](../../contrib/node/dashmate/image/README.md) says. The commands below call it `rdashd:local`, and
dashmate's config `testnet`.

## From dashd to rdashd

dashd goes on serving while rdashd imports and syncs beside it, without the operator key. The evonode is away
twice, for the few minutes of steps 2 and 5. An evonode that is away for longer misses quorum sessions and gets
banned.

**The operator key must never run in both at once.** Two nodes with one key can contradict each other in quorum
sessions, which can get the evonode banned too.

1. While Core runs, note its image, for the way back, and its volume:

   ```bash
   dashmate config get core.docker.image --config=testnet
   volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}' \
     "$(docker ps -qf name=_testnet-core-1)")
   echo "$volume"
   ```

2. Copy dashd's directory while Core is stopped, then let the evonode go on. `--safe` waits, for some minutes or
   longer, until no quorum session needs the evonode. Without it dashmate refuses to stop near one.

   ```bash
   dashmate stop --config=testnet --safe &&
     docker run --rm --network none -v "$volume:/home/dash" --entrypoint sh rdashd:local \
       -c 'rm -rf ~/.dashcore-copy && cp -a --reflink=auto ~/.dashcore ~/.dashcore-copy' && echo copied
   dashmate start --config=testnet
   ```

   The last line runs even if the copy failed, so that the evonode is not away for longer. Go on only after
   "copied". Otherwise run the step again: it makes the copy anew.
3. Import the copy, with the settings dashmate wrote for Core. `import-core` leaves out the operator key and the
   evonode's address. If it stops early, run it again: it continues.

   ```bash
   docker run --rm -i --network none -v "$volume:/home/dash" rdashd:local \
     import-core -importcoredatadir=/home/dash/.dashcore-copy < ~/.dashmate/testnet/core/dash.conf
   docker run --rm --network none -v "$volume:/home/dash" --entrypoint cat rdashd:local \
     /home/dash/.rdashcore/testnet3/import-report.json
   ```

   `"status": "complete"` and `"relation": "equal"` mean that rdashd reached the copy's last block.
4. Let rdashd download the blocks since the copy, still without the key:

   ```bash
   docker run -d --name rdashd-sync -v "$volume:/home/dash" rdashd:local \
     rdashd -datadir=/home/dash/.rdashcore -conf=/home/dash/rdashd-import.conf -listen=0
   docker exec rdashd-sync dash-cli -conf=/home/dash/rdashd-import.conf getblockcount
   dashmate core cli getblockcount --config=testnet
   ```

   rdashd answers after a few seconds. Run the first command only once, and repeat the last two until they give the
   same height. If rdashd has stopped, `docker logs rdashd-sync` says why, and `docker start rdashd-sync` starts it
   again.
5. Stop both, and start the evonode with rdashd's image. That starts every service, so Drive and DAPI find the
   new Core:

   ```bash
   docker stop -t 600 rdashd-sync && docker rm rdashd-sync
   dashmate stop --config=testnet --safe &&
     dashmate config set core.docker.image rdashd:local --config=testnet &&
     dashmate start --config=testnet
   ```

6. Check Core, and then the services that use it:

   ```bash
   dashmate core cli getnetworkinfo --config=testnet     # "subversion" names rdashd
   dashmate core cli "masternode status" --config=testnet     # "state": "READY"
   dashmate status platform --config=testnet
   ```

   Platform's services need a minute. [Below](#when-drive-and-dapi-lose-core) is how to see that Drive and DAPI
   reach Core, and [how to see and lift a ban](#a-ban).
7. When all is well, delete the copy:

   ```bash
   docker run --rm --network none -v "$volume:/home/dash" --entrypoint rm rdashd:local -r /home/dash/.dashcore-copy
   ```

Without the import rdashd doesn't start: on testnet it refuses dashd's directory, and Docker starts it again and
again. `dashmate stop` ends that.

## Back to dashd

dashd's directory is as dashd left it, so the way back is the old image:

```bash
dashmate stop --config=testnet --safe &&
  dashmate config set core.docker.image <the image of step 1> --config=testnet &&
  dashmate start --config=testnet
```

dashd downloads the blocks since. rdashd's directory stays: with rdashd's image, the evonode goes on from it, with
no second import. To free the space, delete `/home/dash/.rdashcore` as in step 7.

`dashmate reset` deletes the volume, and with it both directories.

## When Drive and DAPI lose Core

Drive and DAPI look up Core's address once, when they start. If Core's container alone starts again, after a crash
or a refused start, Docker can give it another address, and they go on calling the old one until they start again
too. That is so with dashd as well. Core is then healthy and Platform is not, and at dashmate's default log level
neither service says why. So look at which started last:

```bash
docker ps -aq --filter name=_testnet- | xargs docker inspect -f '{{.State.StartedAt}} {{.Name}}' | sort |
  grep -e core-1 -e drive_abci -e rs_dapi
```

After a start of the whole node the times lie within seconds of each other. If Core's is later than the other two
by more than that, restart Platform's services:

```bash
dashmate restart --platform --config=testnet
```

To see that DAPI reaches Core, ask it for Core's height:

```bash
printf '\0\0\0\0\0' | curl -sk -D - -o /dev/null -H 'content-type: application/grpc-web+proto' \
  --data-binary @- https://127.0.0.1:1443/org.dash.platform.dapi.v0.Core/getBestBlockHeight
```

A line `grpc-status: 14` means that it doesn't, or that it is still starting. Without a `grpc-status` line it does.
Drive reaches Core when the block height in `dashmate status platform` goes on rising. "wait_for_core" there is
about Core, which is still syncing.

## A ban

An evonode that misses quorum sessions collects a penalty, and at its limit the network bans it. This shows both,
with the ProTx hash of the evonode's registration:

```bash
dashmate core cli "protx info <ProTx hash>" --config=testnet
```

`PoSePenalty` should be 0 or falling, and `PoSeBanHeight` -1. In a ban, `PoSeBanHeight` is the block of the ban,
and `masternode status` gives the state "POSE_BANNED". `dashmate status platform` is no sure sign: in a ban
Tenderdash can be "up" at first and "error" later, with dashd as Core too.

Lift it once the evonode's Core runs and is at the tip, or the next ban follows. Send this from a Dash Core wallet
that has a little tDASH for the fee, with the addresses of the registration:

```bash
dash-cli -testnet protx update_service_evo "<ProTx hash>" '["<public IP>:19999"]' "<operator secret>" \
  "<Platform node ID>" 36656 1443 "" "<address with the fee>"
```

dashmate has two of the values: `dashmate config get core.masternode.operator.privateKey --config=testnet` and
`dashmate config get platform.drive.tenderdash.node.id --config=testnet`. When the transaction has confirmed, which can
take ten minutes and more, `masternode status` gives "READY". Then `dashmate restart --platform --config=testnet`
starts Platform again.
