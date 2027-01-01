#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/closure
mkdir -p "$d/results"
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%S)-XXXXXX")
echo "$r"
unset RUST_TEST_THREADS PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE
step(){
  local name=$1 rc=0
  shift
  echo "$name"
  "$@" >"$r/$name.log" 2>&1 || rc=$?
  printf '%s\t%d\n' "$name" "$rc" >>"$r/status.tsv"
  if ((rc)); then tail -30 "$r/$name.log"; exit "$rc"; fi
}
git rev-parse HEAD > "$r/head"
rustc -Vv > "$r/rustc.txt"
sha256sum Cargo.{toml,lock} crates/gateway/runtime/src/{app,lib,execution_journal,execution_journal/correlation,llm/mod,mcp/security,mcp/upstream/mod,proxy/route_dispatch,proxy/httpproxy,security_events,output_control}.rs crates/security/audit/src/state_journal.rs tests/protocol/gateway_faults.py benchmarks/{run,round3/sample}.py "$d"/*.{sh,py} "$d/budget.md" >"$r/source.sha256"
step baseline sha256sum --quiet -c benchmarks/arch_round{3,4}/SHA256SUMS benchmarks/arch_round4/dispatch/{SHA256SUMS,results/20261227-local/binary.sha256} benchmarks/arch_round3/results/binaries.sha256
step format cargo fmt --all -- --check
step boundaries python3 -B tests/protocol/check_boundaries.py
step audit cargo test --locked -p security-audit
step runtime cargo test --locked -p ai-security-platform-runtime --features security-pii --lib
for n in 1 2 3 4 5; do step "workspace-$n" cargo test --locked; done
step build "$d/build.sh"
sha256sum target/{arch4,arch4b}/gateway target/arch1/load/release/asp-load > "$r/binaries.sha256"
step probe python3 -B "$d/probe.py" target/arch4b/gateway "$r/probe"
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
step default python3 -B "$d/measure.py" "$r/default" old-off new-off
step default_stats python3 -B "$d/stats.py" "$r/default"
step enabled python3 -B "$d/measure.py" "$r/enabled" new-off new-on
step enabled_stats python3 -B "$d/stats.py" "$r/enabled"
for n in 300 600; do step "steady$n" python3 -B "$d/soak.py" "$r/soak" "$n"; sleep 15; done
kill "$monitor" 2>/dev/null || true
wait "$monitor" || true
trap - EXIT
step verify sha256sum --quiet -c "$r/source.sha256" "$r/binaries.sha256"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
cat "$r/status.tsv"
