#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch456
python3 -B "$d/test_review.py"
root=$PWD
src=$1
[[ $src == "$PWD"/target/arch456-???????? ]]
mkdir -p "$src/tests/protocol"
cp -a tests/protocol/fixtures "$src/tests/protocol/"
(cd "$src"
sha256sum --quiet -c "$root/$d/probe.sha256"
cargo test --locked -p ai-security-platform-runtime --lib execution_journal --target-dir "$root/target")
