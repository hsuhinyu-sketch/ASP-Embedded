#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
b=benchmarks/security_round1
r=$b/results
export PYTHONDONTWRITEBYTECODE=1 ASP_BENCH_OUT=$r
unset MALLOC_CONF _RJEM_MALLOC_CONF RUST_TEST_THREADS ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR PYTHONOPTIMIZE
if [[ -e $r ]]; then
  arc=$(mktemp -d "$b/archive.XXXXXX")
  for item in "$r" "$b/report.md" "$b/SHA256SUMS"; do
    if [[ -e $item ]]; then mv "$item" "$arc/"; fi
  done
fi
mkdir -p "$r" "$b/bin"
git diff --exit-code bench-round4 -- benchmarks/round{1,2,3,4}
sha256sum -c benchmarks/round4/SHA256SUMS > "$r/baseline.log"
sha256sum -c benchmarks/round4/results/SHA256SUMS >> "$r/baseline.log"
{ git rev-parse HEAD bench-round4; git status --short; uname -a; lscpu; rustc -V; cargo -V; date -u; } > "$r/environment.log"
{ awk '{print $2}' "$b/inventory/results/source.sha256"; printf '%s\n' benchmarks/run.py benchmarks/src/main.rs benchmarks/Cargo.lock benchmarks/round3/analysis.py tests/protocol/*.py; } | sort -u | xargs sha256sum > "$r/source.sha256"
git diff bench-round4 -- crates/gateway/runtime/src/http/jwt.rs > "$r/sec01.patch"
echo 'Building release'
bash "$b/build.sh" > "$r/build.log" 2>&1
if [[ -x benchmarks/round4/bin/r4 ]]; then
  echo '710bb29881baf5e4335197d9b98dd462d466d5471aa852cb638cc793a8a934c3  benchmarks/round4/bin/r4' | sha256sum -c -
  cp benchmarks/round4/bin/r4 "$b/bin/r4"
else
  tmp=$(mktemp -d "$b/archive.XXXXXX")
  git archive bench-round4 | tar -x -C "$tmp"
  (cd "$tmp" && VERSION=bench-round4 GIT_REVISION=bench-round4 cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform) > "$r/rebuild-r4.log" 2>&1
  cp "$tmp/target/release/ai-security-platform" "$b/bin/r4"
fi
sha256sum "$b/bin/"{gateway,r4} benchmarks/target/release/asp-load > "$r/binaries.sha256"
for i in {1..5}; do
  echo "Parallel cargo test $i"
  code=0
  cargo test --workspace --locked --no-fail-fast > "$r/test-$i.log" 2>&1 || code=$?
  echo "$code" > "$r/test-$i.exit"
  [[ $code = 0 && $(grep -c 'not_before_tests::.* ok$' "$r/test-$i.log") = 5 ]]
done
export ASP_JEMALLOC_DIAGNOSTICS=1
for task in suite reliability depth perf; do
  echo "$task"
  python3 "$b/$task.py" 2>&1 | tee "$r/$task.run"
done
python3 "$b/report.py"
git diff --exit-code bench-round4 -- benchmarks/round{1,2,3,4}
sha256sum -c "$r/source.sha256" > "$r/verified.log"
find "$b" \( -name 'archive.*' -o -name bin -o -name __pycache__ \) -prune -o -type f ! -path "$b/SHA256SUMS" -print0 | sort -z | xargs -0 sha256sum > "$b/SHA256SUMS"
sha256sum -c --quiet "$b/SHA256SUMS"
echo 'Completed and verified'
