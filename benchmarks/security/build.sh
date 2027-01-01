#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/security
mkdir -p "$b/bin"
rev=$(git rev-parse HEAD)-sec2
VERSION=$rev GIT_REVISION=$rev cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -m 755 target/round2-fat/release/ai-security-platform "$b/bin/gateway"
"$b/bin/gateway" -V | grep -Fx "$rev"
cargo build --release --locked --manifest-path benchmarks/Cargo.toml --bin asp-load
