#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch458
r=$(mktemp -d "$d/results/check-XXXXXXXX")
echo "$r"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ARCH456_TRACE CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS RUST_MIN_STACK
ulimit -c 0
bin=target/round2-fat/release/ai-security-platform
debug=target/debug/ai-security-platform
if [[ $# == 0 ]]; then
  cargo test --locked -p ai-security-platform-runtime --lib >"$r/runtime.log" 2>&1
  cargo test --locked >"$r/cargo.log" 2>&1
  cargo build --locked -p ai-security-platform-app --bin ai-security-platform --features security-pii >"$r/debug-build.log" 2>&1
  v="$(git rev-parse HEAD)-arch458"
  VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat >"$r/build.log" 2>&1
elif [[ $# != 1 || $1 != --built ]]; then
  echo "usage: $0 [--built]" >&2
  exit 2
fi
sha256sum "$bin" "$debug" >"$r/binary.sha256"
python3 -B "$d/sampling.py" "$debug" >"$r/sampling-debug.jsonl"
python3 -B "$d/sampling.py" "$bin" >"$r/sampling-release.jsonl"
python3 -B tests/protocol/sampling_profile.py --binary "$bin" >"$r/sampling-profile.log" 2>&1
python3 -B "$d/retry.py" "$bin" >"$r/retry.jsonl"
python3 -B "$d/mcp.py" "$bin" >"$r/mcp.jsonl"
python3 -B "$d/failures.py" "$bin" >"$r/failures.jsonl"
for mode in v2 v3 recovery deadline; do
  dest="$r/$mode"
  if [[ $mode == deadline ]]; then dest="$dest.jsonl"; fi
  python3 -B "$d/../arch453/probe.py" "$mode" "$bin" "$dest" >"$r/$mode.log" 2>&1
done
python3 -B "$d/verify.py" "$r" >"$r/authorizations.json"
python3 -B "$d/recovery.py" "$bin" "$r" >"$r/rejections.jsonl"
python3 -B "$d/../arch453/reopen.py" "$bin" "$r" >"$r/order.json"
python3 -B "$d/../arch457/reopen.py" "$bin" >"$r/reopen.jsonl"
python3 -B "$d/../arch45/verify.py" "$r" >"$r/delivery.json"
python3 -B "$d/../arch453/verify.py" "$r" >"$r/summary.json"
python3 -B tests/protocol/check_boundaries.py >"$r/boundaries.log" 2>&1
sha256sum --quiet -c "$r/binary.sha256"
echo "ARCH-4.5.8 functional checks passed"
