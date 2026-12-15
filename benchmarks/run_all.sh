#!/usr/bin/env bash
# Linux, from any working directory. Previous rounds are immutable inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
b=benchmarks/round4
export PYTHONDONTWRITEBYTECODE=1
r=$b/results
mkdir -p "$b/bin"
git diff --exit-code bench-round3 -- benchmarks/round1 benchmarks/round2 benchmarks/round3 crates/security/policy
(cd benchmarks/round1 && sha256sum -c ../round1.sha256 >/dev/null)
sha256sum -c benchmarks/round2/results/SHA256SUMS >/dev/null
sha256sum -c benchmarks/round3/SHA256SUMS >/dev/null
sha256sum -c benchmarks/round3/results/SHA256SUMS >/dev/null
if [[ -d $r ]]; then
    archive=$(mktemp -d "$b/archive.XXXXXXXX")
    mv "$r" "$archive/"
    for f in report.md SHA256SUMS diagnostics; do
        if [[ -e "$b/$f" ]]; then mv "$b/$f" "$archive/"; fi
    done
fi
mkdir -p "$r" "$b/diagnostics"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$r/stages.log"; }
cool() { stage "cooldown 15s"; sleep 15; }
trap 'stage "ERROR line $LINENO"' ERR
unset _RJEM_MALLOC_CONF RUST_TEST_THREADS ASP_AUDIT_INTERVAL_MS ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_BACKPRESSURE
unset ASP_BENCH_LOG ASP_BENCH_TIMING ALLOCATOR PPROF_ALLOC_ALLOCATOR MALLOC_CONF PPROF_ALLOC_SAMPLE_RATE PPROF_ALLOC_BACKEND
export ASP_JEMALLOC_DIAGNOSTICS=1 ASP_BENCH_OUT=$r ASP_BENCH_BINARY=$b/bin/r4 ASP_BENCH_MICRO=$b/bin/micro
stage "Baseline and Release"
{ git rev-parse HEAD bench-round3 bench-round2; git status --short; uname -a; cat /etc/os-release; LC_ALL=C lscpu; free -b; stat -f -c '%T' "$r"; rustc -Vv; cargo -V; } > "$r/environment.log"
find crates .cargo -type f -print0 | sort -z | xargs -0 sha256sum > "$r/source.log"
sha256sum Cargo.{toml,lock} tests/protocol/*.py benchmarks/{*.py,*.rs,*.sh,Cargo.*,src/*.rs,src/bin/*.rs} benchmarks/round3/{sample.py,analysis.py,limits.rs} "$b"/*.{py,sh} >> "$r/source.log"
bash "$b/baseline.sh" > "$r/baseline.log" 2>&1
bash "$b/build.sh"
stage "jemalloc startup checks"
cargo tree --locked -p ai-security-platform-app -e features -i tikv-jemalloc-sys > "$b/diagnostics/features.log"
grep -q 'tikv-jemalloc-sys feature "unprefixed_malloc_on_supported_platforms"' "$b/diagnostics/features.log"
python3 "$b/control.py" probe
stage "Parallel workspace tests"
python3 benchmarks/test_fixture.py > "$r/fixture.log" 2>&1
for i in {1..5}; do
    stage "parallel $i"
    code=0
    cargo test --workspace --locked --no-fail-fast > "$r/tests-$i.log" 2>&1 || code=$?
    echo "$code" > "$r/tests-$i.exit"
    test "$code" = 0
done
python3 benchmarks/round3/sample.py thermal > "$r/thermal.jsonl" &
therm=$!
trap 'kill "$therm" 2>/dev/null || true' EXIT
cool
stage "Loopback smoke, CPU and storage"
python3 benchmarks/run.py smoke micro > "$r/micro-run.log"
benchmarks/target/release/limits > "$r/limits.jsonl"
for mode in paired unused pipeline-unused; do
    benchmarks/target/release/store "$mode" > "$r/store-$mode.jsonl" &
    jobs_store+=("$!")
done
for pid in "${jobs_store[@]}"; do wait "$pid"; done
cool
stage "Strong persistence"
python3 benchmarks/run.py pressure
ASP_AUDIT_QUEUE=8 python3 benchmarks/run.py drain
ASP_BENCH_OUT=$r/timing ASP_BENCH_TIMING=1 ASP_BENCH_LOG='error,ai_security_platform_runtime::security_events::group_commit=info,asp_audit_timing=debug' python3 benchmarks/run.py pressure
cool
stage "ABBA pressure and all protocols"
python3 "$b/control.py" protocols > "$r/pairs.log"
cool
stage "Equal six-worker MCP allocator comparison"
python3 "$b/control.py" mcp > "$r/six.log"
cool
stage "Policy, content, protected normal tool, capacity, failover and sessions"
python3 benchmarks/run.py policy content protected capacity fault eviction sessions > "$r/checks.log"
python3 "$b/normal.py"
python3 benchmarks/mcp_check.py "$ASP_BENCH_BINARY" 1000 > "$r/mcp-after.jsonl"
cool
stage "Standard soak"
python3 "$b/control.py" standard | tee "$r/standard-summary.log"
cool
stage "Extended soak"
python3 "$b/control.py" extended | tee "$r/extended-summary.log"
cool
stage "Relaxed tcache 300s"
python3 "$b/control.py" relaxed | tee "$r/relaxed-summary.log"
kill "$therm"
wait "$therm" || test "$?" = 143
trap - EXIT
stage "Verification"
sha256sum -c "$r/source.log" >/dev/null
sha256sum -c "$r/binaries.log"
find "$r" -name '*.gz' -print0 | xargs -0 gzip -t
git diff --exit-code bench-round3 -- benchmarks/round1 benchmarks/round2 benchmarks/round3 crates/security/policy
python3 "$b/report.py"
stage "Complete"
find "$r" "$b/diagnostics" -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$r/SHA256SUMS"
sha256sum -c "$r/SHA256SUMS" >/dev/null
sha256sum "$b/report.md" "$r/SHA256SUMS" > "$b/SHA256SUMS"
sha256sum -c "$b/SHA256SUMS"
