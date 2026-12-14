#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
r=benchmarks/results
if [[ -d $r && -n $(ls -A "$r") ]]; then
    backup=$(mktemp -d benchmarks/archive.XXXXXXXX)
    mv "$r" "$backup/"
    if [[ -f benchmarks/report.md ]]; then mv benchmarks/report.md "$backup/"; fi
    echo "Previous run saved under $backup"
fi
bash benchmarks/build.sh
cargo build --release --manifest-path benchmarks/Cargo.toml --locked > "$r/load-build.log" 2>&1
bash benchmarks/micro.sh > "$r/micro-build.log" 2>&1
run_tests() {
    local name=$1 code=0
    cargo test --workspace --locked --no-fail-fast > "$r/$name.log" 2>&1 || code=$?
    echo "$code" > "$r/$name.exit"
}
run_tests tests
RUST_TEST_THREADS=1 run_tests serial
run_tests parallel-recheck
python3 benchmarks/run.py smoke > "$r/smoke.log" 2>&1
python3 benchmarks/run.py micro
bash benchmarks/store.sh
python3 benchmarks/run.py e2e > "$r/runs.log" 2>&1
python3 benchmarks/run.py fault eviction policy content capacity protected sessions pressure
python3 benchmarks/run.py soak
bash benchmarks/verify.sh
test "$(cat "$r/parallel-recheck.exit")" = 0 && test "$(cat "$r/serial.exit")" = 0 && test "$(cat "$r/tests.exit")" = 0
