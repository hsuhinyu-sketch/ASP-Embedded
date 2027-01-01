#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
mkdir -p target/arch4d
v="$(git rev-parse HEAD)-arch44"
VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -m755 target/round2-fat/release/ai-security-platform target/arch4d/gateway
target/arch4d/gateway -V | grep -Fx "$v"
