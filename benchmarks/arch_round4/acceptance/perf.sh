#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/acceptance
r=$1
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF THREADING_MODE PYTHONOPTIMIZE ASP_BENCH_LOG
sha256sum --quiet -c benchmarks/arch_round3/results/binaries.sha256 benchmarks/arch_round4/faults/results/*0X*/binaries.sha256
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
for n in 1 2; do
 sleep 15
 python3 -B "$d/measure.py" "$r/pair$n" old-off new-off >"$r/pair$n.log" 2>&1
 rc=0
 python3 -B "$d/perf.py" "$r/pair$n" >"$r/pair$n.json" || rc=$?
 if ((rc==0)); then break; fi
 if ((rc!=2)); then exit "$rc"; fi
done
