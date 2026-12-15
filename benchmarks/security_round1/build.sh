#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/security_round1
mkdir -p "$b/bin"
revision=$(git rev-parse HEAD)
if [[ -n $(git status --porcelain) ]]; then revision+=-dirty; fi
VERSION=$revision GIT_REVISION=$revision cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform --target-dir target/round2-fat
cp target/round2-fat/release/ai-security-platform "$b/bin/gateway"
"$b/bin/gateway" -V | grep -Fx "$revision"
cargo build --release --locked --manifest-path benchmarks/Cargo.toml --bin asp-load
