# dashmate dash.conf fixtures

`dashd-node/tests/fixtures/dashmate/testnet-evonode.conf` and `local.conf` are the dash.conf that
dashmate writes for its Core service, rendered by `render.mjs` with dashmate's own default configs
(`configs/defaults/`) and template renderer (`src/templates/renderTemplateFactory.js`, the template
`templates/core/dash.conf.dot`).

- Source: dashpay/platform at commit e6fba41a54 (master, 2026-12-19), package `packages/dashmate`.
- Presets:
  - `testnet-evonode`: the testnet defaults as `dashmate setup testnet` sets them for an evonode
    (`platform.enable`, `core.masternode.enable`, Tenderdash in validator mode), with an operator
    key and the external IP 203.0.113.10.
  - `local`: the local defaults as `dashmate setup local` sets them for node `local_1`, with Tor on,
    the Docker host address 172.17.0.1 and an operator key.
- Markers: dashmate generates or the operator enters these values, and `capture.py` replaces each
  rendered value with a marker that the test fills in:
  - `@RPCAUTH@`: each `rpcauth` value after the user name (a random salt and its HMAC);
  - `@OPERATOR_KEY@`: the `masternodeblsprivkey` value;
  - `@TOR_CONTROL@`: the `torpassword` value.

## Recapture

The platform checkout carries its Yarn cache and Plug'n'Play files, so no install is needed.

```
git -C <platform repo> worktree add --detach <dir> e6fba41a54
python3 contrib/node/dashmate/conf/capture.py --platform <dir>
python3 contrib/node/dashmate/conf/capture.py --platform <dir> --check
```

`capture.py` refuses a checkout at another commit. `--check` renders again and compares each
fixture byte for byte. It needs `node` (tested with v24.21.0).
