#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
r=$1
mkdir -p "$r"
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ASP_BENCH_LOG ASP_BENCH_TIMING ASP_AUDIT_QUEUE ASP_AUDIT_BACKPRESSURE PYTHONOPTIMIZE
export ASP_BENCH_OUT="$r/policy"
python3 -B - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,'benchmarks')
import run
run.BIN=Path('target/arch4d/gateway').resolve()
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
for mode in ('audit','shadow','enforce'):
    run.checks('policy',mode)
PY
python3 -B benchmarks/arch_round4/faults/storage.py target/arch4d/gateway "$r/storage" >"$r/storage.log" 2>&1
cargo test --locked -p gateway-mcp --features openapi >"$r/mcp.log" 2>&1
cargo test --locked -p security-integration-runtime --features pii >"$r/integration.log" 2>&1
