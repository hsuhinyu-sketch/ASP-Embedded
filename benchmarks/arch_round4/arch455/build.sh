#!/usr/bin/env bash
set -euo pipefail
echo "11d167a113abebca632b178f9daa893314a52452973ecd4e85062f900d9e1353  crates/gateway/runtime/src/execution_journal.rs" | sha256sum --quiet -c -
v="$(git rev-parse HEAD)-arch455"
VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -D target/round2-fat/release/ai-security-platform target/arch455/gateway
sha256sum target/arch455/gateway crates/gateway/runtime/src/execution_journal.rs
