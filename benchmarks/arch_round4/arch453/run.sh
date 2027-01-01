#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch453
out=$(mktemp -d "$d/results/replay-XXXXXXXX")
echo "$out"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS
bin=target/arch453/gateway
if [[ $# == 0 ]]; then
  cargo test --locked -p ai-security-platform-runtime --lib execution_journal >"$out/unit.log" 2>&1
  v="$(git rev-parse HEAD)-arch453"
  VERSION="$v" GIT_REVISION="$v" cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform --features security-pii --target-dir target/round2-fat >"$out/build.log" 2>&1
  install -D target/round2-fat/release/ai-security-platform "$bin"
else
  bin=$1
fi
sha256sum "$bin" >"$out/binary.sha256"
for mode in v2 v3 recovery deadline; do
  dest="$out/$mode"
  if [[ $mode == deadline ]]; then dest="$dest.jsonl"; fi
  python3 -B "$d/probe.py" "$mode" "$bin" "$dest" >"$out/$mode.log" 2>&1
done
python3 -B "$d/reopen.py" "$bin" "$out" >"$out/reopen.json"
python3 -B "$d/../arch45/verify.py" "$out" > "$out/delivery.json"
python3 -B "$d/verify.py" "$out" | tee "$out/summary.json"
