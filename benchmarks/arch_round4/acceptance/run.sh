#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
a=benchmarks/arch_round4
d=$a/acceptance
r=$(mktemp -d "$d/review-XXXXXXXX")
echo "$r"
unset ASP_EXECUTION_JOURNAL ASP_EXECUTION_JOURNAL_V3 ASP_BENCH_LOG MALLOC_CONF _RJEM_MALLOC_CONF PYTHONOPTIMIZE RUST_TEST_THREADS THREADING_MODE CONNECTION_TERMINATION_DEADLINE CONNECTION_MIN_TERMINATION_DEADLINE ASP_AUDIT_BACKPRESSURE ASP_AUDIT_BATCH ASP_AUDIT_QUEUE ASP_AUDIT_RESERVE_PERCENT ASP_AUDIT_INTERVAL_MS ASP_BENCH_TIMING
sha256sum --quiet -c "$a"/{,closure/,dispatch/,protocols/,faults/}SHA256SUMS "$a"/faults/results/*0X*/{source,binaries}.sha256 benchmarks/arch_round{1,3}/SHA256SUMS benchmarks/security/SHA256SUMS
(cd benchmarks/security; grep ' datasets/cache/' baseline_r1/frozen.sha256 | sha256sum --quiet -c -)
"$d/checks.sh" "$r/checks"
for s in closure/probe protocols/probe faults/lifecycle faults/recovery; do
 n=${s//\//-}
 rc=0
 python3 -B "$a/$s.py" target/arch4d/gateway "$r/$n" >"$r/$n.log" 2>&1 || rc=$?
 if [[ $n == faults-recovery ]]; then echo "$rc" >"$r/recovery.exit"; elif ((rc)); then exit "$rc"; fi
done
python3 -B "$d/deadline.py" target/arch4d/gateway "$r/deadline.jsonl" >"$r/deadline.log" 2>&1
"$d/extra.sh" "$r/extra"
"$d/perf.sh" "$r"
python3 -B "$d/frozen.py" "$r/frozen" >"$r/frozen.log" 2>&1
python3 -B "$d/review.py" "$r" >"$r/summary.json"
find "$r" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$r/SHA256SUMS"
sha256sum --quiet -c "$r/SHA256SUMS"
python3 -c 'import json, sys; result=json.load(open(sys.argv[1]))["result"]; print(result); sys.exit(2 if result=="HOLD" else 0)' "$r/summary.json"
