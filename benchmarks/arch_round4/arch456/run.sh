#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch456
old=benchmarks/arch_round4/arch453
bin=target/arch456/gateway
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ARCH456_TRACE ASP_BENCH_TIMING MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE PYTHONOPTIMIZE ASP_AUDIT_QUEUE ASP_AUDIT_BACKPRESSURE ASP_AUDIT_BATCH ASP_AUDIT_INTERVAL_MS ASP_AUDIT_RESERVE_PERCENT CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE TERMINATION_GRACE_PERIOD_SECONDS
sha256sum --quiet -c "$d/input.sha256" "$d/../arch454/binaries.sha256" "$old/SHA256SUMS"
r=$(mktemp -d "$d/results/replay-XXXXXXXX")
echo "$r"
if [[ ${1:-} != --built ]]; then
 bash "$d/build.sh" >"$r/build.log" 2>&1
 bash "$d/check.sh" "$(head -1 "$r/build.log")" >"$r/tests.log" 2>&1
fi
sha256sum "$bin" target/arch453/gateway target/arch1/load/release/asp-load >"$r/binary.sha256"
{ date -Iseconds; git rev-parse HEAD; uname -a; lscpu; rustc -Vv; free -b; findmnt -T "$r" -o SOURCE,FSTYPE,TARGET; } >"$r/host"
mkdir "$r/contract"
contract="$r/contract"
for name in v2 v3 recovery deadline; do
 dest="$contract/$name"
 if [[ $name == deadline ]]; then dest="$dest.jsonl"; fi
 python3 -B "$old/probe.py" "$name" "$bin" "$dest" >"$contract/$name.log" 2>&1
done
python3 -B "$old/reopen.py" "$bin" "$contract" >"$contract/reopen.json"
python3 -B "$old/../arch45/verify.py" "$contract" >"$contract/delivery.json"
python3 -B "$old/verify.py" "$contract" >"$contract/summary.json"
echo 'contract OK'
export TMPDIR="$(realpath "$r")/work"
mkdir -m700 "$TMPDIR"
test "$(findmnt -n -T "$TMPDIR" -o FSTYPE)" = btrfs
findmnt -n -T "$TMPDIR" -o SOURCE | grep -q '^/dev/nvme'
python3 -B benchmarks/round3/sample.py thermal >"$r/thermal.jsonl" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT
sleep 15
python3 -B "$d/collect.py" "$r" |tee "$r/steps.log"
kill "$monitor" 2>/dev/null || true
trap - EXIT
sha256sum --quiet -c "$r/binary.sha256" "$d/input.sha256"
python3 -B "$d/review.py" "$r" >"$r/summary.json"
python3 -B "$d/tables.py" "$r/summary.json" >"$r/tables.md"
echo 'diagnostic review OK'
