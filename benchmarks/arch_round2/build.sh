#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
version="$(git rev-parse HEAD)-arch2"
VERSION="$version" GIT_REVISION="$version" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
mkdir -p target/arch2
install -m 755 target/round2-fat/release/ai-security-platform target/arch2/gateway
target/arch2/gateway -V | grep -Fx "$version"
