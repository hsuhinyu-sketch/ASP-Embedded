#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
r=$1
mkdir -p "$r"
step(){
 local name=$1 rc=0
 shift
 "$@" >"$r/$name.log" 2>&1 || rc=$?
 printf '%s\t%d\n' "$name" "$rc" >>"$r/status.tsv"
}
step fmt cargo fmt --all -- --check
step docs python3 -B tests/docs/check_docs.py
step public python3 -B tests/docs/check_docs.py --public
step examples python3 -B benchmarks/arch_round4/check.py
step model cargo test --locked -p security-audit --test execution_contract
step schema cargo xtask schema --check
step boundaries python3 -B tests/protocol/check_boundaries.py
cat "$r/status.tsv"
awk '$2!=0{exit 1}' "$r/status.tsv"
