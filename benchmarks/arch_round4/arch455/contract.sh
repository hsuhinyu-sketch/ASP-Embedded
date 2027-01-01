#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch453
out=$(mktemp -d "$d/../arch455/results/contract-XXXXXXXX")
echo "$out"
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS
bin=target/arch455/gateway
sha256sum "$bin" >"$out/binary.sha256"
for mode in v2 v3 recovery deadline; do
  dest="$out/$mode"
  if [[ $mode == deadline ]]; then dest="$dest.jsonl"; fi
  python3 -B "$d/probe.py" "$mode" "$bin" "$dest" >"$out/$mode.log" 2>&1
done
python3 -B "$d/reopen.py" "$bin" "$out" >"$out/reopen.json"
python3 -B "$d/../arch45/verify.py" "$out" > "$out/delivery.json"
python3 -B "$d/verify.py" "$out" | tee "$out/summary.json"
