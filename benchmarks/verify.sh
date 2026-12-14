#!/bin/bash
set -euo pipefail
r=benchmarks/round2/results
(cd benchmarks/round1 && sha256sum -c ../round1.sha256 >/dev/null)
sha256sum -c "$r/source.log" > /dev/null
sed -n '2p;4p' "$r/binary.log" | sha256sum -c -
sha256sum benchmarks/round2/bin/micro benchmarks/target/release/{asp-load,store} > "$r/helpers.log"
find "$r" -name '*.gz' -print0 | xargs -0 gzip -t
python3 benchmarks/report.py
for i in {1..5}; do test "$(cat "$r/tests-$i.exit")" = 0; done
