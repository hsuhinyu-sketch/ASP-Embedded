#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/faults
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 PYTHONOPTIMIZE THREADING_MODE MALLOC_CONF _RJEM_MALLOC_CONF
r=$1
mkdir -p "$r"
sha256sum --quiet -c benchmarks/arch_round4/protocols/results/20261228T101118-P8Lz8S/binaries.sha256
sha256sum target/arch4c/gateway target/arch1/load/release/asp-load "$d"/{steady.sh,soak.py} benchmarks/{run,round3/sample}.py >"$r/inputs.sha256"
for n in 300 600; do
  python3 -B "$d/soak.py" "$r" "$n" >"$r/$n.log" 2>&1
  cat "$r/steady$n.json"
  sleep 15
done
sha256sum --quiet -c "$r/inputs.sha256"
