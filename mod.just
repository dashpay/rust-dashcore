# Settings and variables imported by the `Justfile` and every module

set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

python := if os_family() == "windows" { "python" } else { "python3" }
root := justfile_directory()
# Fuzz targets and the seeds fetcher, which have workflows of their own, the benchmark harness,
# and a proc macro that dash-spv exercises
untested_crates := "dash-fuzz masternode-seeds-fetcher dash-spv-bench git-state"
unix_only := "unsupported on Windows, requires Linux, macOS or WSL"
