#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=benchmarks/arch_round3
r=$d/results
unset RUST_TEST_THREADS PYTHONOPTIMIZE
if [[ -e $r/release || -e $d/SHA256SUMS ]]; then
  echo 'Archive the previous ARCH-3 output before rerunning.' >&2
  exit 1
fi
mkdir -p "$r"
cargo fmt --all -- --check
python3 -B tests/docs/check_docs.py --public
python3 -B tests/protocol/check_boundaries.py >"$r/boundaries.log" 2>&1
cargo test --locked -p ai-security-platform-runtime --features security-pii --lib >"$r/runtime.log" 2>&1
cargo test --locked >"$r/default.log" 2>&1
cargo test --locked -p gateway-mcp --features openapi >"$r/mcp.log" 2>&1
bash benchmarks/arch_round1/profiles.sh >"$r/profiles.log" 2>&1
"$d/build.sh" >"$r/release.log" 2>&1
"$d/verify.sh"
