#!/usr/bin/env bash
set -euo pipefail
b=$PWD/benchmarks/round4
for version in 2 3; do
    dest=$b/bin/r$version
    if [[ $version == 2 ]]; then
        expected=$(awk 'NR==2{print $1}' benchmarks/round2/results/binary.log)
    else
        expected=$(awk 'NR==2{print $1}' benchmarks/round3/results/binaries.log)
    fi
    if [[ -x "$dest" ]] && echo "$expected  $dest" | sha256sum -c -; then
        echo "R$version original"
    else
        src=$(mktemp -d "$b/bin/rebuild.XXXXXXXX")
        git archive "bench-round$version" Cargo.toml Cargo.lock crates .cargo rust-toolchain.toml schema docs examples | tar -x -C "$src"
        (cd "$src" && cargo build --locked --release -p ai-security-platform-app --bin ai-security-platform)
        cp "$src/target/release/ai-security-platform" "$dest"
        echo "R$version rebuilt $(git rev-parse bench-round$version)"
    fi
done
