#!/usr/bin/env bash
cd "$(dirname "$0")/../../.."
source benchmarks/arch_round4/arch454/preflight.sh
r=$1
mkdir -p "$r"
{ date -Iseconds; git rev-parse HEAD; uname -a; lscpu; rustc -Vv; free -b; } >"$r/environment.txt"
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
for n in 300 600; do
 python3 -B "$d/steady.py" "$r/soak" "$n" >"$r/steady$n.log" 2>&1
 cat "$r/soak/steady$n.json"
 sleep 15
done
