#!/usr/bin/env bash
# Stores a verified evo-images recording under test-vectors/evo-v24 (plan §1.2 step 6, §5).
# Usage: store.sh <record.sh work-dir>/out <dest, e.g. test-vectors/evo-v24>
# Before anything is copied, every check passes or the script stops and leaves <dest> as it was:
#  * no manifest and no recording is "dev"; the recorder files are committed and clean at the recorder commit;
#  * every manifest's checks passed, REC and VER (a manifest without VER checks was never replay-verified);
#  * every manifest's `cut` is its directory's name;
#  * recording_sha256, keys.sha256, blocks.prefix_sha256, and the recording's raw and zstd hashes match the files.
# <dest> is then replaced in one step: the new tree is built next to it, keeping derive-kat.json and
# PROVENANCE.md, and exchanged with <dest> (mv -T --exchange); the old tree is deleted afterwards.
# The stored files stay owner-only (directories 0700, files 0600): keys.json holds the images' keys. Git records its
# own modes on commit.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?out dir}"; dest="${2:?dest dir}"
repo="$(cd "$here/../../.." && pwd)"

git -C "$repo" diff --quiet HEAD -- contrib/node/evo-images dash-testkit \
    && [ -z "$(git -C "$repo" status --porcelain -- contrib/node/evo-images dash-testkit)" ] \
    || { echo "store.sh: recorder files are not committed and clean" >&2; exit 1; }

python3 -I - "$out" "$here" "$(git -C "$repo" rev-parse HEAD)" <<'EOF'
import json, os, sys
sys.path.insert(0, sys.argv[2])
import manifest as mf

out, head = sys.argv[1], sys.argv[3]


def fail(what):
    sys.exit(f"store.sh: {what}")


def load(path):
    with open(path, encoding="utf8") as f:
        return json.load(f)


cfg = mf.load_cuts()
rec_dir = os.path.join(out, cfg["recording"])
rec_path = os.path.join(rec_dir, "recording.json")
recording = load(rec_path)
if errs := mf.schema_errors(recording, "recording"):
    fail(errs)
if recording["dev"] or recording["recorder"].get("dirty"):
    fail("the recording is a dev or dirty run")
if recording["recorder"]["commit"] != head:
    fail(f"recorded at {recording['recorder']['commit']}, HEAD is {head}")
zst = os.path.join(rec_dir, recording["blocks"]["file"])
if mf.sha256_file(zst) != recording["blocks"]["zst_sha256"]:
    fail("blocks.dat.zst hash")
raw = mf.zstd_decompress(zst)
if mf.sha256_bytes(raw) != recording["blocks"]["raw_sha256"]:
    fail("blocks.dat hash")
records = mf.split_records(raw, recording["blocks"]["magic"])
rec_sha = mf.sha256_file(rec_path)
if sorted(recording["cuts"]) != sorted(mf.CUT_NAMES):
    fail(f"cuts {sorted(recording['cuts'])}")
for cut in recording["cuts"]:
    doc = load(os.path.join(out, cut, "manifest.json"))
    if errs := mf.schema_errors(doc, "manifest"):
        fail(errs)
    if doc["cut"] != cut:
        fail(f"{cut}: manifest cut is {doc['cut']!r}")
    if doc["dev"]:
        fail(f"{cut}: dev manifest")
    if doc["recording_sha256"] != rec_sha or doc["recording"] != cfg["recording"]:
        fail(f"{cut}: recording_sha256")
    if mf.sha256_file(os.path.join(out, cut, "keys.json")) != doc["keys"]["sha256"]:
        fail(f"{cut}: keys.sha256")
    if mf.sha256_bytes(mf.prefix_bytes(records, recording["blocks"]["magic"], doc["tip"]["height"])) \
            != doc["blocks"]["prefix_sha256"]:
        fail(f"{cut}: prefix_sha256")
    bad = [c["id"] for c in doc["checks"] if not c["ok"]]
    if bad or not any(c["where"] == "VER" for c in doc["checks"]):
        fail(f"{cut}: failed checks {bad} or never replay-verified")
print(f"store.sh: {cfg['recording']} and {len(recording['cuts'])} cuts verified")
EOF

parent="$(dirname "$dest")"
new="$(mktemp -d "$parent/.store.XXXXXX")"
trap 'rm -rf "$new"' EXIT
for f in derive-kat.json PROVENANCE.md; do cp "$dest/$f" "$new/$f"; done
cp -r "$out"/. "$new"/
chmod -R u=rwX,go= "$new"
mv -T --exchange "$new" "$dest"
echo "store.sh: $dest replaced"
