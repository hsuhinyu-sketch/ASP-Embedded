#!/bin/bash
set -euo pipefail
r=benchmarks/results
mkdir -p "$r"
{ date -u; git rev-parse HEAD; git status --short -- . ':!benchmarks'; uname -a; cat /etc/os-release; lscpu; free -b; rustc -Vv; cargo -V; } > "$r/environment.log"
find crates .cargo -type f -print0 | sort -z | xargs -0 sha256sum > "$r/source.log"
sha256sum Cargo.toml Cargo.lock >> "$r/source.log"
cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform 2>&1 | tee "$r/build.log"
b=target/release/ai-security-platform
{ stat -c %s "$b"; sha256sum "$b"; } > "$r/binary.log"
stat -f -c '%T' "$r" > "$r/fs.log"
sha256sum tests/protocol/*.py >> "$r/source.log"
