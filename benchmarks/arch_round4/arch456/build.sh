#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch456
sha256sum --quiet -c "$d/input.sha256"
mkdir -p target
src=$(mktemp -d "$PWD/target/arch456-XXXXXXXX")
echo "$src"
cp -a .cargo Cargo.toml Cargo.lock rust-toolchain.toml crates schema examples "$src/"
python3 -B "$d/instrument.py" "$src"
v="$(git rev-parse HEAD)-arch456"
root=$PWD
(cd "$src"
 sha256sum crates/gateway/runtime/src/{app.rs,execution_journal.rs,execution_journal/clock.rs} crates/security/audit/src/state_journal.rs
 VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir "$root/target/round2-fat")
install -D target/round2-fat/release/ai-security-platform target/arch456/gateway
sha256sum target/arch456/gateway
