#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round1
export ASP_BENCH_OUT="$d/results/recheck" PYTHONDONTWRITEBYTECODE=1 ASP_JEMALLOC_DIAGNOSTICS=1
unset MALLOC_CONF _RJEM_MALLOC_CONF ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR PYTHONOPTIMIZE
sha256sum -c --quiet "$d/results/binaries.sha256"
mkdir "$ASP_BENCH_OUT"
python3 "$d/recheck.py" | tee "$ASP_BENCH_OUT/recheck.log"
python3 "$d/report.py"
sha256sum -c --quiet "$d/results/binaries.sha256" "$d/results/source.sha256"
find "$d" -type f ! -path '*/__pycache__/*' ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$d/SHA256SUMS"
sha256sum -c --quiet "$d/SHA256SUMS"
