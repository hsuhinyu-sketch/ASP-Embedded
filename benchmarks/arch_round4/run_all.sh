#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round4
mkdir -p "$d"/{results,diagnostics}
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
diag="$d/diagnostics/${r##*/}"
mkdir "$diag"
echo "$r"
step() {
  local name=$1 rc=0
  shift
  "$@" >"$r/$name.log" 2>&1 || rc=$?
  printf '%s\t%d\n' "$name" "$rc" >>"$r/status.tsv"
  if ((rc)); then cat "$r/$name.log"; exit "$rc"; fi
}
git rev-parse HEAD > "$diag/head"
rustc -Vv > "$diag/rustc.txt"
sha256sum crates/security/audit/tests/execution_contract.rs "$d"/{run_all.sh,check.py,fixtures/*} docs/protocol/{execution-record-contract,security-governance-plan}.md > "$diag/inputs.sha256"
step archive sha256sum --quiet -c benchmarks/arch_round3/SHA256SUMS
step inputs sha256sum --quiet -c benchmarks/arch_round3/results/inputs.sha256
step binaries sha256sum --quiet -c benchmarks/arch_round3/results/binaries.sha256
step snapshot sha256sum --quiet -c "$d/reference/preflight.sha256"
step examples python3 -B "$d/check.py"
step format cargo fmt --all -- --check
step docs python3 -B tests/docs/check_docs.py
step public python3 -B tests/docs/check_docs.py --public
step boundaries python3 -B tests/protocol/check_boundaries.py
unset RUST_TEST_THREADS
step audit cargo test --locked -p security-audit
step verify sha256sum --quiet -c "$diag/inputs.sha256"
cat "$r/status.tsv"
