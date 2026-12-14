#!/bin/bash
set -eu
for mode in paired unused pipeline-unused; do
    benchmarks/target/release/store "$mode" > "benchmarks/results/store-$mode.jsonl" &
    pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
