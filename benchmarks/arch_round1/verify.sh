#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round1
s=benchmarks/security
export ASP_BENCH_OUT="$d/results" PYTHONDONTWRITEBYTECODE=1 ASP_JEMALLOC_DIAGNOSTICS=1
unset MALLOC_CONF _RJEM_MALLOC_CONF ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR PYTHONOPTIMIZE
r=$ASP_BENCH_OUT
mkdir -p "$r"
if [[ -f "$r/broker.jsonl" ]]; then
  echo "Use a new results directory or archive the current run first." >&2
  exit 1
fi
check_baseline() {
  sha256sum -c --quiet "$s/SHA256SUMS"
  (cd "$s"; cmp datasets/manifest.json baseline_r1/datasets/manifest.json
    grep ' datasets/cache/' baseline_r1/frozen.sha256 | sha256sum -c --quiet)
  grep '/security/bin/gateway$' "$s/results_r2/binaries.sha256" | sha256sum -c --quiet
}
check_baseline
{ git rev-parse HEAD; uname -a; rustc -V; python3 -V; date -u; lscpu; } > "$r/environment.log"
sha256sum target/arch1/gateway target/arch1/load/release/{asp-load,broker-contract} "$s/bin/gateway" > "$r/binaries.sha256"
find crates -type f \( -name '*.rs' -o -name Cargo.toml \) -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/source.sha256"
sha256sum Cargo.toml Cargo.lock benchmarks/{Cargo.toml,Cargo.lock,run.py} benchmarks/round3/{analysis,sample}.py benchmarks/security_round2/bench.py benchmarks/security_round1/{suite,depth,reliability}.py tests/protocol/*.py schema/config.json examples/profiles/device-assistant.yaml docs/reference/configuration-guide.md docs/architecture/README.md .github/workflows/pii.yml >>"$r/source.sha256"
python3 tests/protocol/check_security_report.py --binary target/arch1/gateway --pii >"$r/deployment.log" 2>&1
target/arch1/load/release/broker-contract >"$r/broker.jsonl"
python3 "$d/replay.py" contracts pairs soak | tee "$r/replay.log"
check_baseline
sha256sum -c --quiet "$r/binaries.sha256" "$r/source.sha256"
python3 "$d/report.py"
find "$d" -type f ! -path '*/__pycache__/*' ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$d/SHA256SUMS"
sha256sum -c --quiet "$d/SHA256SUMS"
