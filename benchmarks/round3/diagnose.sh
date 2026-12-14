#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/round3
export ASP_BENCH_BINARY=$b/bin/probe
export ASP_BENCH_OUT=$(mktemp -d "$b/reprobe.XXXXXXXX")
echo "Independent probe logs in $ASP_BENCH_OUT"
unset ALLOCATOR PPROF_ALLOC_ALLOCATOR PPROF_ALLOC_SAMPLE_RATE MALLOC_CONF
export ASP_AUDIT_BACKPRESSURE=failClosed ASP_AUDIT_QUEUE=256 ASP_AUDIT_BATCH=64 ASP_AUDIT_INTERVAL_MS=2
sha256sum "$ASP_BENCH_BINARY" "$b/bin/r2" > "$ASP_BENCH_OUT/binaries.log"
python3 "$b/sample.py" thermal > "$ASP_BENCH_OUT/thermal.jsonl" &
sampler=$!
trap 'kill "$sampler" || true' EXIT
python3 benchmarks/run.py pressure
sleep 15
python3 "$b/sample.py" original 300
sleep 15
MALLOC_CONF=narenas:4,dirty_decay_ms:250,muzzy_decay_ms:0 python3 "$b/sample.py" decay 150
