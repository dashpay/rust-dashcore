"""Decides what a pull request tests from the files changed since a base commit.

Subcommands:
    crates <base> [untested...]   Print the tested crates the files affect, with their dependents
    platforms <base>              Print the files that can behave differently on another OS or architecture
"""

import json
import os
import re
import subprocess
import sys

# Files outside every crate that no crate's build or tests read. Any other file outside every crate tests them all.
IGNORED = re.compile(r"""
    .*\.md
    | \.codecov\.yml | \.editorconfig | \.gitignore | \.manki\.yml | \.pre-commit-config\.yaml
    | LICENSE | _typos\.toml | deny\.toml
    | contrib/logo/.* | contrib/run_clippy\.py
    | \.github/(?!actions/setup-self-hosted/|workflows/(build-and-test|rust)\.yml$|mod\.just$|scripts/affected_crates\.py$).*
""", re.VERBOSE)

# What each OS runs differently without naming a platform in its source
PLATFORM_FILES = {".github/workflows/build-and-test.yml", ".github/workflows/rust.yml", "Justfile",
                  "contrib/run_clippy.py", "contrib/setup-dashd.py", "dash-spv/src/logging.rs",
                  "dash-spv/src/storage/io.rs", "dash-spv/src/storage/migrator/v2.rs", "mod.just",
                  "rust-toolchain.toml"}
PLATFORM_CODE = re.compile(
    r"\btarget_(os|arch|family|vendor|env|abi|endian|pointer_width|feature|has_atomic\w*|thread_local)\b|^\s*\[\s*target\s*\."
    r"|\bcfg(_attr)?\s*!?\s*\([^\]]*?\b(unix|windows)\b"
    r"|\bstd::os::|\bos::(\{|(unix|windows|linux|macos|fd)\b)", re.MULTILINE)


def affected(metadata, files, untested):
    """Returns the tested crates that hold one of `files` or depend on one that does.

    A file outside every crate can change any of them, so it affects every tested crate unless `IGNORED` lists it.
    """

    root = metadata["workspace_root"]

    # A crate in a nested folder matches no file, so its changes test every crate.
    crate_of_dir = {}

    for package in metadata["packages"]:
        crate_of_dir[os.path.relpath(os.path.dirname(package["manifest_path"]), root)] = package["name"]

    dependents = {name: [] for name in crate_of_dir.values()}

    for package in metadata["packages"]:
        for dependency in package["dependencies"]:
            if "path" in dependency and dependency["name"] in dependents:
                dependents[dependency["name"]].append(package["name"])

    crates = set()

    for file in files:
        if IGNORED.fullmatch(file):
            continue

        top_dir = file.split("/")[0]

        if top_dir not in crate_of_dir:
            crates = set(crate_of_dir.values())
            break

        crates.add(crate_of_dir[top_dir])

    pending = list(crates)

    while pending:
        crate = pending.pop()

        for dependent in dependents[crate]:
            if dependent not in crates:
                crates.add(dependent)
                pending.append(dependent)

    return sorted(crates - set(untested))


def platform_specific(files, read):
    """Returns the `files` whose text names a platform before or after the change.

    `read` returns both versions of a file as one text.
    """

    return [file for file in files if file in PLATFORM_FILES
            or file.endswith((".rs", ".toml")) and PLATFORM_CODE.search(read(file))]


def run(*command):
    return os.fsdecode(subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout)


def main():
    command, base, *untested = sys.argv[1:]
    files = run("git", "diff", "-z", "--name-only", "--no-renames", base, "HEAD").split("\0")[:-1]

    if command == "crates":
        metadata = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1"))
        print(*affected(metadata, files, untested))
    elif command == "platforms":
        # An added or deleted file is missing from one of the two commits.
        print(*platform_specific(files, lambda file: "\n".join(
            run("git", "show", f"{commit}:{file}") for commit in (base, "HEAD")
            if run("git", "--literal-pathspecs", "ls-tree", "--full-tree", "--name-only", commit, "--", file))))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
