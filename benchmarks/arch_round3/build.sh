#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
version="$(git rev-parse HEAD)-arch3"
VERSION="$version" GIT_REVISION="$version" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
mkdir -p target/arch3
install -m 755 target/round2-fat/release/ai-security-platform target/arch3/gateway
target/arch3/gateway -V | grep -Fx "$version"
