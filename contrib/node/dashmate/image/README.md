# rdashd image for dashmate

An image dashmate can run as its Core service. It holds `rdashd`, `rdash-cli` and three
wrappers:

- `dashd` runs `rdashd` and `dash-cli` runs `rdash-cli`, each with the arguments it is given. Both
  read `$HOME/.dashcore/dash.conf`, where dashmate mounts it;
- `import-core` makes rdashd's data directory from Dash Core's in the same volume. It reads
  dashmate's `dash.conf` from its standard input.

dashmate starts the service with the command `dashd`. `rdashd` keeps its data in
`$HOME/.rdashcore` if that directory exists, which is so after `import-core`, and otherwise in
`$HOME/.dashcore`.

The image runs as user `dash` (uid and gid 1000) with home `/home/dash`, which is a volume, as
Dash Core's release image does. It has no Tor setup.

## Build

```
contrib/node/dashmate/image/build.sh <tag> <context-dir>
```

`build.sh` builds `rdashd` and `rdash-cli` with `cargo build --release --locked`
(it needs `jq` to read where cargo put them), refuses a binary that needs a newer glibc than the base
image's 2.39, copies the binaries and the wrappers into `<context-dir>`, and runs
`docker build -t <tag>`.

## Use with dashmate

```
dashmate config set core.docker.image <tag>
dashmate start
```

That is enough for a new Core volume. For one that holds Dash Core's data, run `import-core`
first: [An evonode under dashmate](../../../../rdashd/doc/evonode.md) has the steps, and the way
back. Without it `rdashd` exits at start with a message that says so, because it never writes to
Dash Core's mainnet, testnet or devnet data. On regtest it imports data it recognises in place and
refuses the rest.

`dashmate core cli <command>` then runs `dash-cli` in the container, which reads the same
`dash.conf` and the cookie `rdashd` writes.

With Platform disabled, `dashmate status` (dashmate 5.1.2) stops with a TypeError on any Core
image, Dash Core's own included. `dashmate status core` and `dashmate status --format json` work.
