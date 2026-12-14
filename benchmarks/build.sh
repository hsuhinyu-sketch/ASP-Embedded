#!/bin/bash
set -euo pipefail
r=benchmarks/round2/results
mkdir -p "$r" benchmarks/round2/bin
{ date -u; git rev-parse HEAD; git status --short -- . ':!benchmarks'; uname -a; cat /etc/os-release; LC_ALL=C lscpu; LC_ALL=C free -b; rustc -Vv; cargo -V; } > "$r/environment.log"
find crates .cargo -type f -print0 | sort -z | xargs -0 sha256sum > "$r/source.log"
sha256sum Cargo.toml Cargo.lock tests/protocol/*.py benchmarks/{*.py,*.sh,*.rs,Cargo.*,src/*.rs,src/bin/*.rs} >> "$r/source.log"
stat -f -c '%T' "$r" > "$r/fs.log"
args=(--release --locked -p ai-security-platform-app --bin ai-security-platform)
CARGO_PROFILE_RELEASE_LTO=thin cargo build "${args[@]}" 2>&1 | tee "$r/thin.log"
cp target/release/ai-security-platform benchmarks/round2/bin/asp-thin
cargo build "${args[@]}" --target-dir target/round2-fat --message-format=json-render-diagnostics >target/round2-release-artifacts.jsonl 2>"$r/build.log"
for b in target/round2-fat/release/ai-security-platform benchmarks/round2/bin/asp-thin; do
    stat -c %s "$b"
    sha256sum "$b"
done > "$r/binary.log"
