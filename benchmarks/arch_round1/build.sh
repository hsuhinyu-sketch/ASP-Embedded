#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
version="$(git rev-parse HEAD)-arch1"
VERSION="$version" GIT_REVISION="$version" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
mkdir -p target/arch1
install -m 755 target/round2-fat/release/ai-security-platform target/arch1/gateway
target/arch1/gateway -V | grep -Fx "$version"
cargo build --locked --release --manifest-path benchmarks/Cargo.toml --target-dir target/arch1/load --bin asp-load --bin broker-contract
