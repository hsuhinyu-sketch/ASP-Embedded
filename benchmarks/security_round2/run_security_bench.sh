#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
b=benchmarks/security_round2
base=benchmarks/security_round1
r=$b/results
export PYTHONDONTWRITEBYTECODE=1 ASP_BENCH_OUT=$r
unset MALLOC_CONF _RJEM_MALLOC_CONF RUST_TEST_THREADS ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR PYTHONOPTIMIZE
if [[ -e $r ]]; then
  arc=$(mktemp -d "$b/archive.XXXXXX")
  for item in "$r" "$b/report.md" "$b/SHA256SUMS"; do
    if [[ -e $item ]]; then mv "$item" "$arc/"; fi
  done
fi
mkdir -p "$r" "$b/bin"
baseline() {
  git diff --exit-code bench-sec-round1 -- benchmarks/round{1,2,3,4} "$base"
  sha256sum -c "$base/SHA256SUMS"
}
baseline > "$r/baseline.log"
{ git rev-parse HEAD bench-sec-round1; git status --short; uname -a; lscpu; rustc -V; cargo -V; date -u; } > "$r/environment.log"
git diff bench-sec-round1 -- crates > "$r/storage.patch"
sha256sum crates/security/audit/src/{rotating,rotating_tests}.rs crates/gateway/runtime/src/{security_events.rs,security_events/group_commit.rs} Cargo.lock benchmarks/{run.py,src/main.rs,Cargo.lock,round3/analysis.py} "$base/"{perf,suite}.py > "$r/source.sha256"
echo 'Building release'
bash "$b/build.sh" > "$r/build.log" 2>&1
if [[ -x $base/bin/gateway ]]; then
  head -1 "$base/results/binaries.sha256" | sha256sum -c -
  cp "$base/bin/gateway" "$b/bin/sec1"
else
  tmp=$(mktemp -d "$b/archive.XXXXXX")
  git archive bench-sec-round1 | tar -x -C "$tmp"
  (cd "$tmp" && VERSION=bench-sec-round1 GIT_REVISION=bench-sec-round1 cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform) > "$r/rebuild-sec1.log" 2>&1
  cp "$tmp/target/release/ai-security-platform" "$b/bin/sec1"
fi
sha256sum "$b/bin/"{gateway,sec1} benchmarks/target/release/asp-load > "$r/binaries.sha256"
for i in {1..5}; do
  echo "Parallel cargo test $i"
  code=0
  cargo test --workspace --locked --no-fail-fast > "$r/test-$i.log" 2>&1 || code=$?
  echo "$code" > "$r/test-$i.exit"
  [[ $code = 0 ]]
  grep -q 'reserve_concurrent_admission_keeps_dispatch_and_denial_evidence .* ok$' "$r/test-$i.log"
  grep -q 'reserve_validation_and_mixed_group_boundaries .* ok$' "$r/test-$i.log"
done
export ASP_JEMALLOC_DIAGNOSTICS=1
python3 "$b/bench.py" 2>&1 | tee "$r/bench.log"
python3 "$b/report.py"
baseline > "$r/verified.log"
sha256sum -c "$r/source.sha256" "$r/binaries.sha256" >> "$r/verified.log"
find "$b" \( -name 'archive.*' -o -name bin -o -name __pycache__ \) -prune -o -type f ! -path "$b/SHA256SUMS" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$b/SHA256SUMS"
sha256sum -c --quiet "$b/SHA256SUMS"
echo 'Completed and verified'
