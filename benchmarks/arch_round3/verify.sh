#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round3
r="$d/results"
bin=target/arch3/gateway
export PYTHONDONTWRITEBYTECODE=1 ASP_BENCH_OUT="$r/release"
unset PYTHONOPTIMIZE MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT
sha256sum -c --quiet benchmarks/arch_round2/{SHA256SUMS,results/release/binaries.sha256} benchmarks/security/SHA256SUMS
(cd benchmarks/security; grep ' datasets/cache/context.jsonl$' baseline_r1/frozen.sha256 | sha256sum -c --quiet)
mkdir "$ASP_BENCH_OUT"
sha256sum "$bin" target/arch2/gateway target/arch1/load/release/asp-load >"$r/binaries.sha256"
sha256sum Cargo.toml Cargo.lock crates/gateway/runtime/src/mcp/{handler,fanout,single,dispatch,tasks,task_tests,security,security_tests,reverse,session_security,upstream/mod}.rs crates/gateway/runtime/src/proxy/httpproxy.rs docs/architecture/README.md tests/protocol/{check_boundaries,mcp_security_profile,mcp_wire_profile,workflow_profile,workflow_durable_profile,sampling_profile}.py benchmarks/{run,security/evaluate}.py >"$r/inputs.sha256"
{ uname -a; git rev-parse HEAD; date -u; rustc -V; lscpu; } >"$r/environment.log"
artifacts=$(mktemp -d target/arch3/fixtures.XXXXXX)
profile() {
  local name="$1" suite="$2"
  shift 2
  echo "Running $name"
  python3 "tests/protocol/${suite}_profile.py" --binary "$bin" --report "$artifacts/$name.json" "$@" >"$r/$name.log" 2>&1
  cp "$artifacts/$name.json" "$r/"
}
profile wire mcp_wire
profile security mcp_security
profile sampling sampling
profile workflow workflow
profile restricted workflow --restricted-tools
profile output workflow --output-control
profile durable workflow_durable
python3 "$d/compare.py" | tee "$r/replay.log"
sha256sum -c --quiet "$r/binaries.sha256" benchmarks/arch_round2/SHA256SUMS
python3 "$d/report.py"
find "$d" -type f ! -name SHA256SUMS ! -path '*/__pycache__/*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$d/SHA256SUMS"
sha256sum -c --quiet "$d/SHA256SUMS"
