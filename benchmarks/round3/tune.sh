#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/round3
export ASP_BENCH_BINARY=$b/gateway.sh ASP_BENCH_OUT=$(mktemp -d "$b/reprobe.XXXXXXXX")
echo "$ASP_BENCH_OUT"
sha256sum "$b/gateway.sh" "$b/bin/r3" > "$ASP_BENCH_OUT/versions.log"
python3 "$b/sample.py" thermal > "$ASP_BENCH_OUT/thermal.jsonl" &
sampler=$!
trap 'kill "$sampler" || true' EXIT
python3 "$b/sample.py" decay 300
