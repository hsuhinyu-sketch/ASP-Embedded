#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/sec3/sec31
arch=benchmarks/arch_round4/arch458
mkdir -p "$d/results"
r=$(mktemp -d "$d/results/run-XXXXXXXX")
echo "$r"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ARCH456_TRACE CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS RUST_MIN_STACK
ulimit -c 0
bin=target/round2-fat/release/ai-security-platform
debug=target/debug/ai-security-platform
trap 'echo "Check failed at line $LINENO. See $r" >&2' ERR
{
  git rev-parse HEAD
  rustc --version
  cargo --version
  python3 --version
  sha256sum "$d/fixtures/cases.jsonl" "$d/probe.py"
} >"$r/environment.log"
cargo test --locked -p gateway-llm >"$r/llm.log" 2>&1
cargo test --locked -p ai-security-platform-runtime --lib >"$r/runtime.log" 2>&1
cargo test --locked >"$r/cargo.log" 2>&1
cargo check --locked -p gateway-llm --no-default-features >"$r/data-only.log" 2>&1
cargo build --locked -p ai-security-platform-app --bin ai-security-platform --features security-pii >"$r/debug-build.log" 2>&1
v="$(git rev-parse HEAD)-sec31"
VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat >"$r/build.log" 2>&1
sha256sum "$bin" "$debug" >"$r/binary.sha256"
python3 -B "$d/probe.py" "$bin" "$r/release" >"$r/release.log" 2>&1
python3 -B "$d/probe.py" "$debug" "$r/debug" >"$r/debug.log" 2>&1
python3 -B "$d/verify.py" "$r/release" "$r/debug" >"$r/projection.json"
# Keep all output here. Reuse ARCH-4.5.8's assertions without modifying its archive.
python3 -B "$arch/sampling.py" "$debug" >"$r/sampling-debug.jsonl"
python3 -B "$arch/sampling.py" "$bin" >"$r/sampling-release.jsonl"
python3 -B tests/protocol/sampling_profile.py --binary "$bin" >"$r/sampling-profile.log" 2>&1
python3 -B "$arch/retry.py" "$bin" >"$r/retry.jsonl"
python3 -B "$arch/mcp.py" "$bin" >"$r/mcp.jsonl"
python3 -B "$arch/failures.py" "$bin" >"$r/failures.jsonl"
for mode in v2 v3 recovery deadline; do
  dest="$r/$mode"
  if [[ $mode == deadline ]]; then dest="$dest.jsonl"; fi
  python3 -B "$arch/../arch453/probe.py" "$mode" "$bin" "$dest" >"$r/$mode.log" 2>&1
done
python3 -B "$arch/verify.py" "$r" >"$r/authorizations.json"
python3 -B "$arch/recovery.py" "$bin" "$r" >"$r/rejections.jsonl"
python3 -B "$arch/../arch453/reopen.py" "$bin" "$r" >"$r/order.json"
python3 -B "$arch/../arch457/reopen.py" "$bin" >"$r/reopen.jsonl"
python3 -B "$arch/../arch45/verify.py" "$r" >"$r/delivery.json"
python3 -B "$arch/../arch453/verify.py" "$r" >"$r/summary.json"
python3 -B tests/protocol/check_boundaries.py >"$r/boundaries.log" 2>&1
sha256sum --quiet -c "$r/binary.sha256"
python3 -B "$arch/review.py" "$r" >"$r/arch458.json"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
echo "SEC-3.1 and ARCH-4.5.8 functional checks passed"
