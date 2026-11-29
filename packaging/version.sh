#!/bin/sh
# Prints the release version: [workspace.package] version in the top-level Cargo.toml.
set -eu
sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' "$(dirname "$0")/../Cargo.toml" | head -n1
