#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
b=benchmarks/security
r=$b/results_r2
verify(){
 (cd "$b/baseline_r1"; sed 's@  benchmarks/security/@  @' SHA256SUMS | sha256sum -c --quiet; sha256sum -c --quiet frozen.sha256)
 (cd "$b"; cmp datasets/manifest.json baseline_r1/datasets/manifest.json; grep ' datasets/cache/' baseline_r1/frozen.sha256 | sha256sum -c --quiet)
}
verify
export PYTHONDONTWRITEBYTECODE=1 ASP_BENCH_OUT="$r"
unset PYTHONOPTIMIZE MALLOC_CONF _RJEM_MALLOC_CONF ASP_AUDIT_QUEUE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_BACKPRESSURE ASP_AUDIT_RESERVE_PERCENT ASP_BENCH_LOG THREADING_MODE ADMIN_ADDR STATS_ADDR READINESS_ADDR
if [[ -d $r ]]; then
  arc=$(mktemp -d "$b/archive.XXXXXX")
  for p in results_r2 SHA256SUMS report_r2.md; do
    if [[ -e $b/$p ]]; then mv "$b/$p" "$arc/"; fi
  done
fi
mkdir -p "$r" "$b/bin"
{ git rev-parse HEAD; uname -a; lscpu; rustc -V; cargo -V; python3 -V; date -u
python3 -c 'import importlib.util as u,shutil;print({x:(bool(u.find_spec(x)),shutil.which(x)) for x in ("garak","pyrit")})'
} > "$r/environment.log"
sha256sum benchmarks/{run.py,src/main.rs,Cargo.lock,round3/analysis.py} benchmarks/security_round1/{suite.py,reliability.py,depth.py,fixtures.jsonl} tests/protocol/*.py Cargo.lock docs/examples/rag-llm-poc.md > "$r/deps.sha256"
find crates -type f \( -name '*.rs' -o -name Cargo.toml \) -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$r/source.sha256"
bash "$b/build.sh" > "$r/build.log" 2>&1
cargo build --locked --release --manifest-path benchmarks/Cargo.toml --bin broker-contract >> "$r/build.log" 2>&1
benchmarks/target/release/broker-contract > "$r/broker.jsonl"
sha256sum "$b/bin/gateway" benchmarks/target/release/{asp-load,broker-contract} > "$r/binaries.sha256"
export ASP_JEMALLOC_DIAGNOSTICS=1
for task in auth_contract evaluate controls cost paired report_r2; do
  python3 "$b/$task.py" 2>&1 | tee "$r/$task.log"
done
verify
sha256sum -c --quiet "$r/source.sha256" "$r/deps.sha256" "$r/binaries.sha256"
find "$b" \( -name 'archive.*' -o -name baseline_r1 -o -name bin -o -name cache -o -name __pycache__ \) -prune -o -type f ! -path "$b/SHA256SUMS" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$b/SHA256SUMS"
sha256sum "$b/baseline_r1/SHA256SUMS" "$b/baseline_r1/frozen.sha256" >> "$b/SHA256SUMS"
sha256sum -c --quiet "$b/SHA256SUMS"
echo 'Completed and verified'
