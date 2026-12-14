#!/usr/bin/env bash
set -euo pipefail
b=$PWD/benchmarks/round3
src=$(mktemp -d "$b/bin/probe.XXXXXX")
git archive bench-round2 Cargo.toml Cargo.lock crates .cargo rust-toolchain.toml schema docs examples | tar -x -C "$src"
python3 "$b/instrument.py" "$src"
if [[ ! -x "$b/bin/r2" ]]; then
    bash "$b/baseline.sh"
fi
cd "$src"
cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --target-dir "$OLDPWD/target/round2-fat"
cp "$OLDPWD/target/round2-fat/release/ai-security-platform" "$b/bin/probe"
