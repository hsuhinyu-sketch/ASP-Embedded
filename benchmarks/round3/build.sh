#!/usr/bin/env bash
set -euo pipefail
b=benchmarks/round3
r=$b/results
mkdir -p "$r" "$b/bin"
cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform --target-dir target/round2-fat --message-format=json-render-diagnostics > "$r/artifacts.jsonl" 2>"$r/build.log"
cp target/round2-fat/release/ai-security-platform "$b/bin/r3"
cargo build --release --locked --manifest-path benchmarks/Cargo.toml > "$r/load-build.log" 2>&1
bash "$b/micro.sh" > "$r/micro-build.log" 2>&1
stat -c '%n %s' "$b"/bin/{r2,r3} > "$r/size.log"
sha256sum "$b"/bin/{r2,r3,micro} benchmarks/target/release/{store,asp-load,limits} > "$r/binaries.log"
