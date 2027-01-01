#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
mkdir -p target/arch4b
v="$(git rev-parse HEAD)-arch42b"
VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -m755 target/round2-fat/release/ai-security-platform target/arch4b/gateway
target/arch4b/gateway -V | grep -Fx "$v"
