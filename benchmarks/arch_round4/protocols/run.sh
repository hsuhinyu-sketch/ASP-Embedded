#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/protocols
prev=benchmarks/arch_round4/closure
mkdir -p "$d/results"
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%S)-XXXXXX")
echo "$r"
unset RUST_TEST_THREADS PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE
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
{ printf '%s\0' Cargo.toml Cargo.lock "$d"/*.{sh,py} "$d/budget.md" "$prev"/{probe,stats}.py benchmarks/{run,round3/sample}.py benchmarks/arch_round1/profiles.sh scripts/prepare_release.py
  find crates tests/protocol -type f \( -name '*.rs' -o -name Cargo.toml -o -name '*.py' \) -print0
} | LC_ALL=C sort -zu | xargs -0 sha256sum > "$r/source.sha256"
step baseline sha256sum --quiet -c "$prev/SHA256SUMS" "$prev/results/20261228T092515-KyWbUe/binaries.sha256"
step format cargo fmt --all -- --check
step boundaries python3 -B tests/protocol/check_boundaries.py
step profiles bash benchmarks/arch_round1/profiles.sh
step rag cargo test --locked -p gateway-rag
step runtime cargo test --locked -p ai-security-platform-runtime --features security-pii --lib
for n in 1 2 3 4 5; do step "workspace-$n" cargo test --locked; done
step build "$d/build.sh"
sha256sum target/{arch4b,arch4c}/gateway target/arch1/load/release/asp-load > "$r/binaries.sha256"
step v2 python3 -B "$prev/probe.py" target/arch4c/gateway "$r/v2"
step v3 python3 -B "$d/probe.py" target/arch4c/gateway "$r/v3"
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
step default python3 -B "$d/measure.py" "$r/default" old-off new-off
step default_stats python3 -B "$prev/stats.py" "$r/default"
step enabled python3 -B "$d/measure.py" "$r/enabled" new-off new-on
step enabled_stats python3 -B "$prev/stats.py" "$r/enabled"

kill "$monitor" 2>/dev/null || true
wait "$monitor" || true
trap - EXIT
step verify sha256sum --quiet -c "$r/source.sha256" "$r/binaries.sha256"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
cat "$r/status.tsv"
