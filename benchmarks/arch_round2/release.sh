#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round2
r=$d/results/release
export ASP_BENCH_OUT="$r" PYTHONDONTWRITEBYTECODE=1 ASP_JEMALLOC_DIAGNOSTICS=1
unset MALLOC_CONF _RJEM_MALLOC_CONF ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR PYTHONOPTIMIZE
sha256sum --quiet -c benchmarks/arch_round1/SHA256SUMS benchmarks/security/SHA256SUMS benchmarks/arch_round1/results/binaries.sha256
(cd benchmarks/security && grep ' datasets/cache/' baseline_r1/frozen.sha256 | sha256sum -c --quiet)
mkdir "$r"
sha256sum target/arch{1,2}/gateway target/arch1/load/release/asp-load > "$r/binaries.sha256"
{ date -u; git rev-parse HEAD; rustc -V; uname -a; lscpu; } > "$r/platform.log"
python3 tests/protocol/pii_profile.py --native-only --binary target/arch2/gateway --report "$r/pii-tests.json" > "$r/pii-tests.log" 2>&1
python3 tests/protocol/mcp_wire_profile.py --binary target/arch2/gateway --report "$r/wire.json" > "$r/wire.log" 2>&1
python3 "$d/release.py" | tee "$r/replay.log"
sha256sum --quiet -c "$r/binaries.sha256"
python3 "$d/report.py"
find "$d" -type f ! -path '*/__pycache__/*' ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$d/SHA256SUMS"
sha256sum --quiet -c "$d/SHA256SUMS"
