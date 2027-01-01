#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
base=benchmarks/arch_round4
d=$base/arch45
out=$(mktemp -d "$d/results/replay-XXXXXXXX")
echo "$out"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS
bin=target/arch45/gateway
if [[ $# == 0 ]]; then
  cargo test --locked -p ai-security-platform-runtime --lib execution_journal >"$out/unit.log" 2>&1
  v="$(git rev-parse HEAD)-arch45"
  VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat >"$out/build.log" 2>&1
  install -D target/round2-fat/release/ai-security-platform "$bin"
else
  bin=$1
fi
sha256sum "$bin" >"$out/binary.sha256"
python3 -B "$base/closure/probe.py" "$bin" "$out/v2" >"$out/v2.log" 2>&1
python3 -B "$base/protocols/probe.py" "$bin" "$out/v3" >"$out/v3.log" 2>&1
python3 -B "$base/faults/recovery.py" "$bin" "$out/recovery" >"$out/recovery.log" 2>&1
python3 -B "$base/acceptance/deadline.py" "$bin" "$out/deadline.jsonl" >"$out/deadline.log" 2>&1
python3 -B "$d/verify.py" "$out" | tee "$out/summary.json"
