#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
bin=$(sed -n 's/.*Running unittests src\/lib.rs (\(target\/debug\/deps\/ai_security_platform_runtime-[a-f0-9]*\)).*/\1/p' "$1")
test -x "$bin"
sha256sum "$bin"
for i in {1..100}; do
  echo "trial $i"
  "$bin" --exact proxy::gateway::tests::single_listener_removal_releases_port
done
