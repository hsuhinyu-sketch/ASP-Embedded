#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
mkdir -p target/arch4c
v="$(git rev-parse HEAD)-arch43"
VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -m755 target/round2-fat/release/ai-security-platform target/arch4c/gateway
target/arch4c/gateway -V | grep -Fx "$v"
