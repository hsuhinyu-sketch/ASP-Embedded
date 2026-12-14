#!/usr/bin/env bash
# Use a hash-verified original if available. Otherwise rebuild the tagged tree.
set -euo pipefail
base=$PWD/benchmarks/round3
expected=$(awk 'NR==2{print $1}' benchmarks/round2/results/binary.log)
if [[ -x "$base/bin/r2" ]] && echo "$expected  $base/bin/r2" | sha256sum -c -; then
    echo "original"
else
    src=$(mktemp -d "$base/bin/r2.XXXXXX")
    git archive bench-round2 Cargo.toml Cargo.lock crates .cargo rust-toolchain.toml schema docs examples | tar -x -C "$src"
    (cd "$src" && cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform)
    cp "$src/target/release/ai-security-platform" "$base/bin/r2"
    echo "rebuilt $(git rev-parse bench-round2)"
fi
