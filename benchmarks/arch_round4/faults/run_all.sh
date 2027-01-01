#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/faults
prev=benchmarks/arch_round4/protocols
base=benchmarks/arch_round4/closure
mkdir -p "$d/results"
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%S)-XXXXXX")
echo "$r"
unset RUST_TEST_THREADS PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE ASP_AUDIT_BACKPRESSURE ASP_AUDIT_BATCH ASP_AUDIT_QUEUE ASP_AUDIT_RESERVE_PERCENT ASP_AUDIT_INTERVAL_MS ASP_BENCH_TIMING TERMINATION_GRACE_PERIOD_SECONDS
step(){
  local name=$1 rc=0
  shift
  echo "$name"
  "$@" >"$r/$name.log" 2>&1 || rc=$?
  printf '%s\t%d\n' "$name" "$rc" >>"$r/status.tsv"
  if ((rc)); then tail -22 "$r/$name.log"; exit "$rc"; fi
}
git rev-parse HEAD > "$r/head"
rustc -Vv > "$r/rustc.txt"
uname -srvmo > "$r/kernel"
lscpu > "$r/cpu"
{ printf '%s\0' Cargo.{toml,lock} "$d"/*.{sh,py} "$d/budget.md" "$prev"/{probe.py,listener.sh} "$base"/{probe,stats}.py benchmarks/{Cargo.toml,Cargo.lock,run.py,round3/analysis.py,round3/sample.py,security_round1/suite.py,security_round1/perf.py,security_round2/bench.py} benchmarks/arch_round1/profiles.sh scripts/prepare_release.py
  find crates tests/protocol benchmarks/src -type f \( -name '*.rs' -o -name Cargo.toml -o -name '*.py' \) -print0
} | LC_ALL=C sort -zu | xargs -0 sha256sum > "$r/source.sha256"
step baseline sha256sum --quiet -c "$prev/SHA256SUMS" "$prev/results/20261228T101118-P8Lz8S/binaries.sha256"
step build "$d/build.sh"
step store cargo build --locked --offline --release --manifest-path benchmarks/Cargo.toml --target-dir target/arch1/load --bin store
sha256sum target/{arch4c,arch4d}/gateway target/arch1/load/release/{asp-load,store} > "$r/binaries.sha256"
step gates "$d/gates.sh" "$r/gates"
bin=target/arch4d/gateway
step v2 python3 -B "$base/probe.py" "$bin" "$r/v2"
step v3 python3 -B "$prev/probe.py" "$bin" "$r/v3"
step recovery python3 -B "$d/recovery.py" "$bin" "$r/recovery"
step lifecycle python3 -B "$d/lifecycle.py" "$bin" "$r/lifecycle"
step broker target/arch1/load/release/store pipeline-unused
step storage python3 -B "$d/storage.py" "$bin" "$r/storage"
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
sleep 15
pairs(){
  local prefix=$1
  step "${prefix}default" python3 -B "$d/measure.py" "$r/${prefix}default" old-off new-off
  step "${prefix}default_stats" python3 -B "$base/stats.py" "$r/${prefix}default"
  step "${prefix}enabled" python3 -B "$d/measure.py" "$r/${prefix}enabled" new-off new-on
  step "${prefix}enabled_stats" python3 -B "$base/stats.py" "$r/${prefix}enabled"
}
pairs ''
rc=0
python3 -B "$d/review.py" "$r" performance >"$r/performance.log" || rc=$?
if ((rc==2)); then
  pairs 'repeat-'
elif ((rc)); then
  exit "$rc"
fi
for n in 300 600; do
  step "steady$n" python3 -B "$d/candidate.py" "$r/soak" "$n"
  sleep 15
done
kill "$monitor" 2>/dev/null || true
wait "$monitor" || true
trap - EXIT
step review python3 -B "$d/review.py" "$r"
step verify sha256sum --quiet -c "$r/source.sha256" "$r/binaries.sha256"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
cat "$r/status.tsv"
