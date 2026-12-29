# Release builds of rdashd

| File | What it does |
|---|---|
| `build.sh OUT_DIR [TARGET...]` | Builds `rdashd-<version>-<platform>.tar.gz` for x86_64 and aarch64 Linux, and `SHA256SUMS`, from the checked-out commit |
| `check-repro.sh OUT_DIR [TARGET...]` | Runs `build.sh` twice in different directories and compares the archives |
| `install-smoke.sh ARCHIVE [ROOTFS]` | Installs an archive in a container with the oldest Debian it runs on, and runs it under systemd |
| `launchd-smoke.sh RDASHD` | On macOS, runs a built rdashd under launchd with the plist; node-gate's macOS job does it on every run |
| `fast-import-smoke.sh ARCHIVE DASH_BIN_DIR` | Imports a dashd data directory with an archive's rdashd and `source-report.py`, in fast mode |
| `requirements.txt` | The pinned zig, cargo-zigbuild and libclang |
| `glibc.py`, `sbom.py`, `licenses.py` | Used by `build.sh`: the glibc floor and the libraries loaded; the bill of materials; the licenses of what is linked in |
| `licenses/` | License texts of software whose package has none |
| `rdashd.service`, `org.dash.rdashd.plist` | The service files, for systemd and launchd |

An archive holds `rdashd`, `rdash-cli` and `rdash-wallet` in `bin/`, `LICENSE`, and in `share/` the operator
pages, the service files, `source-report.py` for the fast import, `sbom.cdx.json` (CycloneDX 1.5: every
crate the binaries are built from, with its checksum) and `licenses/`: every crate, C or C++ library and
toolchain runtime linked into the binaries, with its license texts. The binaries load no library but glibc,
2.31 or later on x86_64 and 2.34 or later on aarch64.

`build.sh` stops at a license text that isn't in `licenses/reviewed.txt` (a line that only names a copyright
holder doesn't count), at a crate whose texts don't grant its license, and at a build script that links something
`licenses.py` doesn't have for that version of the crate. Read the text or look at what the crate compiles,
then add it. Three things aren't found that way: other people's work that a crate's license field doesn't
mention (`INSIDE` in `licenses.py` has those we know), a library named only by a `#[link]` attribute, and a
change to the toolchains' runtimes.

## Making a release

1. Check out the release commit. Its `Cargo.toml` must take no crate from a local repository:
   `grep 'file://' Cargo.toml` prints nothing.
2. `cargo deny check`
3. `contrib/node/release/check-repro.sh OUT_DIR`, on two machines if possible, and compare their
   `SHA256SUMS`.
4. `contrib/node/release/install-smoke.sh OUT_DIR/first/rdashd-<version>-x86_64-linux-gnu.tar.gz`
5. `contrib/node/release/fast-import-smoke.sh` with the same archive and the `bin` directory of Dash Core
   v24.0.x.
6. Sign `SHA256SUMS` with the release key. No script here signs or holds a key.

## Installing

[`rdashd/doc/install.md`](../../../rdashd/doc/install.md), which `install-smoke.sh` follows. The archive
carries the operator pages as `share/README.md` and `share/doc/`.
