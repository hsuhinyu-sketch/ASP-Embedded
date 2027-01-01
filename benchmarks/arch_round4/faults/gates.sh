#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
r=$1
mkdir -p "$r"
unset RUST_TEST_THREADS ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3
step(){
 local name=$1 rc=0
 shift
 echo "$name"
 "$@" >"$r/$name.log" 2>&1 || rc=$?
 printf '%s\t%d\n' "$name" "$rc" >>"$r/status.tsv"
 if ((rc)); then tail -22 "$r/$name.log"; exit "$rc"; fi
}
step fmt cargo fmt --all -- --check
step boundaries python3 -B tests/protocol/check_boundaries.py
step profiles bash benchmarks/arch_round1/profiles.sh
step runtime cargo test --locked -p ai-security-platform-runtime --features security-pii --lib
for i in {1..5}; do step "workspace-$i" cargo test --locked; done
step listener benchmarks/arch_round4/protocols/listener.sh "$r/workspace-5.log"
