#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
b=benchmarks/security
r=$b/results
export PYTHONDONTWRITEBYTECODE=1 ASP_BENCH_OUT="$r"
unset PYTHONOPTIMIZE MALLOC_CONF _RJEM_MALLOC_CONF ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR
if [[ -d $r ]]; then
  arc=$(mktemp -d "$b/archive.XXXXXX")
  for p in results SHA256SUMS report.md; do
    if [[ -e $b/$p ]]; then mv "$b/$p" "$arc/"; fi
  done
fi
mkdir -p "$r" "$b/bin"
if [[ ! -d $b/bin/python/polars ]]; then
  python3 -m pip install --only-binary=:all: --target "$b/bin/python" 'polars==1.35.2' > "$r/install.log" 2>&1
fi
{ git rev-parse HEAD; uname -a; lscpu; rustc -V; cargo -V; python3 -V; date -u
python3 -c 'import importlib.util as u,shutil;print({x:(bool(u.find_spec(x)),shutil.which(x)) for x in ("garak","pyrit")})'
} > "$r/environment.log"
sha256sum benchmarks/{run.py,src/main.rs,Cargo.lock,round3/analysis.py} benchmarks/security_round1/{suite.py,reliability.py,depth.py,fixtures.jsonl} tests/protocol/*.py Cargo.lock docs/examples/rag-llm-poc.md > "$r/deps.sha256"
python3 "$b/datasets.py"
bash "$b/build.sh" > "$r/build.log" 2>&1
sha256sum "$b/bin/gateway" benchmarks/target/release/asp-load > "$r/binaries.sha256"
export ASP_JEMALLOC_DIAGNOSTICS=1
for task in evaluate controls cost report; do
  python3 "$b/$task.py" 2>&1 | tee "$r/$task.log"
done
sha256sum -c --quiet "$r/deps.sha256" "$r/binaries.sha256"
find "$b" \( -name 'archive.*' -o -name bin -o -name cache -o -name __pycache__ \) -prune -o -type f ! -path "$b/SHA256SUMS" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$b/SHA256SUMS"
sha256sum -c --quiet "$b/SHA256SUMS"
echo 'Completed and verified'
