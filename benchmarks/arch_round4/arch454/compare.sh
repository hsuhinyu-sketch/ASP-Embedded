#!/usr/bin/env bash
cd "$(dirname "$0")/../../.."
source benchmarks/arch_round4/arch454/preflight.sh
r=$1
if [[ ${2:-} == disk ]]; then
 mkdir -p "$r"
 export TMPDIR="$(realpath "$r")/work"
 mkdir -m 700 "$TMPDIR"
 { python3 -B -c 'import tempfile, os; print(tempfile.gettempdir()); assert tempfile.gettempdir()==os.environ["TMPDIR"]'
   findmnt -T "$TMPDIR" -o SOURCE,FSTYPE,TARGET
 } >"$r/filesystem.txt"
 test "$(findmnt -n -T "$TMPDIR" -o FSTYPE)" = btrfs
 sleep 15
else
 test -s "$r/soak/steady600.json"
fi
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal-load.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT

step(){
 local label=$1 code=0
 shift
 test ! -e "$r/$label.log"
 printf '%s\t%s\tstart\n' "$(date -Iseconds)" "$label" |tee -a "$r/status.tsv"
 "$@" >"$r/$label.log" 2>&1 || code=$?
 printf '%s\t%s\t%d\n' "$(date -Iseconds)" "$label" "$code" |tee -a "$r/status.tsv"
 if ((code)); then tail -12 "$r/$label.log"; return "$code"; fi
}
pairs(){
 local label=$1 first=$2 last=$3 attempt code path
 for attempt in 1 2; do
  path="$r/$label-$attempt"
  step "$label-$attempt" python3 -B "$d/measure.py" "$path" "$first" "$last"
  code=0
  python3 -B "$d/perf.py" "$path" > "$path.json" || code=$?
  if ((code==0)); then return 0; fi
  if ((code!=2)); then return "$code"; fi
  echo "HOLD $label $attempt" | tee -a "$r/holds.log"
 done
}
if [[ ${2:-} != disk ]]; then
 pairs base base-off candidate-off
 pairs adjacent prior-off candidate-off
fi
pairs enabled candidate-off candidate-on
pairs send prior-on candidate-on
step storage python3 -B "$d/storage.py" "$candidate" "$r/storage"
sleep 15
step prior python3 -B "$d/storage.py" target/arch45/gateway "$r/prior" ledger
sleep 15
step group python3 -B "$d/group.py" "$r/group"
if [[ ${2:-} == disk ]]; then exit 0; fi
sleep 15
step index python3 -B "$d/index.py" "$r/index"
