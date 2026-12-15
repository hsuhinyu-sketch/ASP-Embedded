#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/security_round2
mkdir -p "$b/bin"
rev=$(git rev-parse HEAD)-$(git diff bench-sec-round1 -- crates | sha256sum | cut -c1-12)
VERSION=$rev GIT_REVISION=$rev cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform --target-dir target/round2-fat
# Publish by rename so a concurrent version check never sees an open writer.
candidate=$(mktemp "$b/bin/.gateway.XXXXXX")
install -m 755 target/round2-fat/release/ai-security-platform "$candidate"
"$candidate" -V | grep -Fx "$rev"
mv -f "$candidate" "$b/bin/gateway"
cargo build --release --locked --manifest-path benchmarks/Cargo.toml --bin asp-load
