#!/bin/sh
# Run the inline tests of src/lib.rt with rustc. This does not run Rattle:
# the Rust dialect line is stripped and the rest is compiled as ordinary Rust.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed '/^#!\[dialect(Rust)\]$/d' src/lib.rt > "$work/lib.rs"
rustc --test "$work/lib.rs" -o "$work/tests"
"$work/tests"
