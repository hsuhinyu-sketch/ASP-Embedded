#!/usr/bin/env bash
# Linux. Run from anywhere. Round 1 is read-only input.
set -euo pipefail
cd "$(dirname "$0")/.."
base=benchmarks/round2
r=$base/results
mkdir -p "$base/bin"
(cd benchmarks/round1 && sha256sum -c ../round1.sha256 >/dev/null)
if [[ -e "$r" ]]; then
    old=$(mktemp -d "$base/archive.XXXXXXXX")
    mv "$r" "$old/"
    if [[ -f "$base/report.md" ]]; then mv "$base/report.md" "$old/"; fi
fi
mkdir "$r"
log_stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$r/stages.log"; }
trap 'log_stage "ERROR line $LINENO"' ERR
unset RUST_TEST_THREADS ASP_BENCH_OUT ASP_BENCH_BINARY
export ASP_AUDIT_QUEUE=256 ASP_AUDIT_BATCH=64 ASP_AUDIT_INTERVAL_MS=2 ASP_AUDIT_BACKPRESSURE=failClosed
log_stage 'Release builds'
bash benchmarks/build.sh
cargo build --release --manifest-path benchmarks/Cargo.toml --locked > "$r/load-build.log" 2>&1
bash benchmarks/micro.sh > "$r/micro-build.log" 2>&1
log_stage 'Workspace tests'
python3 benchmarks/test_fixture.py >"$r/fixture.log" 2>&1
for i in {1..5}; do
    log_stage "parallel $i"
    code=0
    cargo test --workspace --locked --no-fail-fast > "$r/tests-$i.log" 2>&1 || code=$?
    echo "$code" > "$r/tests-$i.exit"
done
log_stage 'Smoke and component measurements'
python3 benchmarks/run.py smoke > "$r/smoke.log" 2>&1
python3 benchmarks/run.py micro > "$r/micro-run.log" 2>&1
bash benchmarks/store.sh
log_stage 'Strong persistence'
if [[ -x "$base/bin/asp-round1" ]]; then
    expected=$(awk 'NR==2{print $1}' benchmarks/round1/results/binary.log)
    echo "$expected  $base/bin/asp-round1" | sha256sum -c - > "$r/replay-hash.log"
    strip --strip-all -o "$base/bin/asp-round1-stripped" "$base/bin/asp-round1"
    stat -c %s "$base/bin/asp-round1-stripped" > "$r/strip-only.log"
    ASP_BENCH_OUT="$r/replay" ASP_BENCH_BINARY="$base/bin/asp-round1" python3 benchmarks/run.py pressure > "$r/replay.log" 2>&1
fi
python3 benchmarks/run.py pressure > "$r/pressure-run.log" 2>&1
ASP_AUDIT_QUEUE=8 python3 benchmarks/run.py drain > "$r/drain-run.log" 2>&1
log_stage 'Full LTO protocol measurements'
python3 benchmarks/run.py e2e > "$r/runs.log" 2>&1
log_stage 'ThinLTO comparison'
ASP_BENCH_OUT="$r/thin" ASP_BENCH_BINARY="$base/bin/asp-thin" python3 benchmarks/run.py e2e > "$r/thin-runs.log" 2>&1
log_stage 'Policy, content, protected tool, capacity, failover, sessions'
python3 benchmarks/run.py policy content protected capacity fault eviction sessions > "$r/checks.log" 2>&1
python3 benchmarks/mcp_check.py target/round2-fat/release/ai-security-platform 1000 > "$r/mcp-after.jsonl"
log_stage 'Soak 300s'
python3 benchmarks/run.py soak
if [[ -x "$base/bin/asp-round1" ]]; then
    log_stage 'Balanced crossover'
    python3 benchmarks/recheck.py > "$r/order.log"
    cp -r "$base/diagnostics/order" "$r/order"
fi
log_stage 'Verify and report'
bash benchmarks/verify.sh
log_stage 'Complete'
find "$r" -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$r/SHA256SUMS"
sha256sum -c "$r/SHA256SUMS" >/dev/null
