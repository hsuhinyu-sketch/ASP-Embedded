#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round1
r=$d/results
unset RUST_TEST_THREADS PYTHONOPTIMIZE
export PYTHONDONTWRITEBYTECODE=1
if [[ -d $r ]]; then
  mkdir -p target
  previous=$(mktemp -d target/arch1-previous.XXXXXX)
  for name in results report.md SHA256SUMS; do
    if [[ -e $d/$name ]]; then mv "$d/$name" "$previous/"; fi
  done
  echo "Archived previous output under $previous"
fi
mkdir -p "$r"
cargo fmt --all -- --check > "$r/fmt.log" 2>&1
cargo xtask schema --check > "$r/schema.log" 2>&1
python3 tests/docs/check_docs.py --public > "$r/docs.log" 2>&1
python3 tests/protocol/check_boundaries.py > "$r/boundaries.log" 2>&1
"$d/profiles.sh" > "$r/profiles.log" 2>&1
for i in 1 2 3 4 5; do
  cargo test --locked >"$r/test$i.log" 2>&1
done
cargo test --locked -p security-types -p security-pipeline -p security-rag -p security-pii-patterns -p security-content -p security-pii -p security-capability-broker >"$r/components.log" 2>&1
cargo test --locked -p ai-security-platform-runtime --features security-pii --lib >"$r/feature.log" 2>&1
"$d/build.sh" > "$r/build.log" 2>&1
"$d/verify.sh"
