#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch457
r=$(mktemp -d "$d/results/check-XXXXXXXX")
echo "$r"
bin=target/debug/ai-security-platform
unset PYTHONOPTIMIZE ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ARCH456_TRACE CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS
if [[ ${1:-} != --built ]]; then
 cargo test --locked -p ai-security-platform-runtime --lib >"$r/runtime.log" 2>&1
 cargo build --locked -p ai-security-platform-app --bin ai-security-platform --features security-pii >"$r/build.log" 2>&1
fi
sha256sum "$bin" >"$r/binary.sha256"
python3 -B "$d/reopen.py" "$bin" >"$r/reopen.jsonl"
for mode in v2 recovery deadline; do
 dest="$r/$mode"
 if [[ $mode == deadline ]]; then dest="$dest.jsonl"; fi
 python3 -B "$d/../arch453/probe.py" "$mode" "$bin" "$dest" >"$r/$mode.log" 2>&1
done
python3 -B "$d/../arch45/verify.py" "$r" >"$r/delivery.json"
sha256sum --quiet -c "$r/binary.sha256"
