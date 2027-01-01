#!/usr/bin/env bash
set -euo pipefail
d=benchmarks/arch_round4/arch455
r=$d/results/run-xl3gxngq
export TMPDIR="$(realpath "$r")/work"
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE PYTHONOPTIMIZE ASP_BENCH_TIMING ASP_AUDIT_QUEUE ASP_AUDIT_BACKPRESSURE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_RESERVE_PERCENT
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal-resume.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
result=0
step(){
 local key=$1 rc=0
 shift
 printf '%s %s start\n' "$(date -Iseconds)" "$key"|tee -a "$r/status"
 "$@" >"$r/$key.log" 2>&1 || rc=$?
 printf '%s %s %d\n' "$(date -Iseconds)" "$key" "$rc"|tee -a "$r/status"
 if ((rc)); then tail -8 "$r/$key.log"; return "$rc"; fi
}
for version in arch45 arch455; do
 for mode in first stable; do
  label="$version-$mode"
  if [[ "$label" == arch45-first ]]; then result=2; continue; fi
  if ! step "$label" python3 -B "$d/adapt.py" storage "target/$version/gateway" "$r/$label" "$mode" ledger; then
   grep -Fxq 'AssertionError: restart isolation' "$r/$label.log" || exit 1
   result=2
  fi
 done
done
sha256sum --quiet -c "$r/binary.sha256"
exit "$result"
