#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch455
b=benchmarks/arch_round4/arch454
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE PYTHONOPTIMIZE ASP_BENCH_TIMING ASP_AUDIT_QUEUE ASP_AUDIT_BACKPRESSURE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_RESERVE_PERCENT
sha256sum --quiet -c "$b/binaries.sha256" "$b/SHA256SUMS"
r=$(mktemp -d "$d/results/run-XXXXXXXX")
echo "$r"
bin=target/arch455/gateway
sha256sum "$bin" >"$r/binary.sha256"
export TMPDIR="$(realpath "$r")/work"
mkdir -m700 "$TMPDIR"
findmnt -T "$TMPDIR" -o SOURCE,FSTYPE,TARGET |tee "$r/device"
test "$(findmnt -n -T "$TMPDIR" -o FSTYPE)" = btrfs
python3 -B -c 'import os,tempfile; assert tempfile.gettempdir()==os.environ["TMPDIR"]'
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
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
pairs(){
 local label=$1 i rc
 for i in 1 2; do
  step "$label-$i" python3 -B "$d/adapt.py" measure "$r/$label-$i" "$2" "$3"
  rc=0
  python3 -B "$b/perf.py" "$r/$label-$i" >"$r/$label-$i.json" || rc=$?
  if ((rc==0)); then return 0; fi
  if ((rc!=2)); then exit "$rc"; fi
  result=2
  echo "HOLD $label-$i" | tee -a "$r/status"
 done
}
step group python3 -B "$d/adapt.py" group "$r/group"
sleep 15
pairs adjacent control-on candidate-on
pairs send prior-on candidate-on
pairs enabled candidate-off candidate-on
pairs base base-off candidate-off
step audit python3 -B "$d/adapt.py" storage "$bin" "$r/audit" first pressure queue standard extreme
for version in arch45 arch455; do
 for mode in first stable; do
  label="$version-$mode"
  if ! step "$label" python3 -B "$d/adapt.py" storage "target/$version/gateway" "$r/$label" "$mode" ledger; then
   grep -Fxq 'AssertionError: restart isolation' "$r/$label.log" || exit 1
   result=2
  fi
 done
done
sha256sum --quiet -c "$r/binary.sha256"
exit "$result"
