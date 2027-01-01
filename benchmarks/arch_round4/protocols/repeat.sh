#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/protocols
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%S)-repeat-XXXXXX")
echo "$r"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE
sha256sum --quiet -c "$1/source.sha256" "$1/binaries.sha256"
cp "$1/binaries.sha256" "$r/"
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
for mode in default enabled; do
  names=(old-off new-off)
  if [[ $mode == enabled ]]; then names=(new-off new-on); fi
  python3 -B "$d/measure.py" "$r/$mode" "${names[@]}" >"$r/$mode.log" 2>&1
  python3 -B benchmarks/arch_round4/closure/stats.py "$r/$mode" | tee "$r/${mode}_stats.log"
done
kill "$monitor" 2>/dev/null || true
wait "$monitor" || true
trap - EXIT
sha256sum --quiet -c "$r/binaries.sha256"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
