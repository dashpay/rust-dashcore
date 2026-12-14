#!/usr/bin/env bash
set -ex

REPO_DIR=$(git rev-parse --show-toplevel)

# shellcheck source=./fuzz-util.sh
source "$REPO_DIR/fuzz/fuzz-util.sh"

# Check that input files are correct Windows file names
checkWindowsFiles

if [ "$1" == "" ]; then
  targetFiles="$(listTargetFiles)"
else
  # Accept either a direct path-like arg (e.g., hashes/cbor) or underscore form (hashes_cbor)
  if [ -f "fuzz_targets/$1.rs" ]; then
    targetFiles="fuzz_targets/$1.rs"
  else
    # Convert underscores to directory separators to match our layout
    converted="${1//_//}"
    if [ -f "fuzz_targets/$converted.rs" ]; then
      targetFiles="fuzz_targets/$converted.rs"
    else
      # Fallback to original behavior
      targetFiles="fuzz_targets/$1.rs"
    fi
  fi
fi

cargo --version
rustc --version

# Ensure we don't trigger ThinLTO/internalization issues with honggfuzz's link flags
# `bitcoin_hashes` weakens its hashes under `hashes_fuzz`, not `fuzzing`
export RUSTFLAGS="${RUSTFLAGS:-} -C lto=no --cfg=hashes_fuzz"

# Testing
# honggfuzz's build script fails unless `cargo-hfuzz` has the version of the locked library
[ -f "$REPO_DIR/Cargo.lock" ] || cargo generate-lockfile
honggfuzzVersion=$(cargo pkgid honggfuzz)
honggfuzzVersion=${honggfuzzVersion##*[#@]}
cargo install --force honggfuzz --version "$honggfuzzVersion" --no-default-features
for targetFile in $targetFiles; do
  targetName=$(targetFileToName "$targetFile")
  echo "Fuzzing target $targetName ($targetFile)"
  if [ -d "hfuzz_input/$targetName" ]; then
    HFUZZ_INPUT_ARGS="-f hfuzz_input/$targetName/input"
  else
    HFUZZ_INPUT_ARGS=""
  fi
  HFUZZ_RUN_ARGS="--run_time 60 -v $HFUZZ_INPUT_ARGS" cargo hfuzz run "$targetName"

  checkReport "$targetName"
done
