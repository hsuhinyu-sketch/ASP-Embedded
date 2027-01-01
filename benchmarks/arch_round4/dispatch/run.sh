#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/dispatch
mkdir -p "$d/results" target/arch4
r=$(mktemp -d "$d/results/$(date -u +%Y%m%dT%H%M%S)-XXXXXX")
echo "$r"
unset ASP_EXECUTION_JOURNAL PYTHONOPTIMIZE RUST_TEST_THREADS MALLOC_CONF _RJEM_MALLOC_CONF
step(){
  local name=$1 status=0
  shift
  "$@" >"$r/$name.log" 2>&1 || status=$?
  printf '%s\t%d\n' "$name" "$status" >>"$r/status.tsv"
  if ((status)); then tail -40 "$r/$name.log"; exit "$status"; fi
}
step baseline sha256sum --quiet -c benchmarks/arch_round{3,4}/SHA256SUMS benchmarks/arch_round3/results/binaries.sha256
sha256sum Cargo.{toml,lock} crates/gateway/runtime/src/{app,lib,execution_journal,proxy/route_dispatch,mcp/upstream/mod}.rs tests/protocol/gateway_faults.py "$d"/{budget.md,probe.py,reconcile.py,run.sh} > "$r/source.sha256"
step fmt cargo fmt --all -- --check
step boundaries python3 -B tests/protocol/check_boundaries.py
step audit cargo test --locked -p security-audit
step runtime cargo test --locked -p ai-security-platform-runtime --features security-pii --lib
for i in 1 2 3 4 5; do step "workspace-$i" cargo test --locked; done
version="$(git rev-parse HEAD)-arch42"
step build env VERSION="$version" GIT_REVISION="$version" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat
install -m755 target/round2-fat/release/ai-security-platform target/arch4/gateway
sha256sum target/arch4/gateway > "$r/binary.sha256"
step probe python3 -B "$d/probe.py" target/arch4/gateway "$r/probe"
step reconcile python3 -B "$d/reconcile.py" "$r/probe"
step verify sha256sum --quiet -c "$r/source.sha256" "$r/binary.sha256"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
cat "$r/status.tsv"
