#!/bin/bash
set -euo pipefail
r=benchmarks/results
sha256sum -c "$r/source.log" > /dev/null
tail -n 1 "$r/binary.log" | sha256sum -c -
sha256sum target/release/micro benchmarks/target/release/{asp-load,store} > "$r/helpers.log"
gzip -t "$r"/*.gz
python3 benchmarks/report.py
find "$r" -maxdepth 1 -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$r/SHA256SUMS"
sha256sum -c "$r/SHA256SUMS" > /dev/null
