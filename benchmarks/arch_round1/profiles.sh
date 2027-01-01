#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -B - <<'PY'
from scripts.prepare_release import PROFILES
import subprocess
for name, features in {**PROFILES, 'mcp-native':'gateway-mcp,security-s1,security-pii,tls-aws-lc', 'device':'gateway-mcp,gateway-llm,security-s1,security-pii,tls-aws-lc'}.items():
    print(name, features, flush=True)
    subprocess.run(['cargo','check','--locked','--offline','-p','ai-security-platform-app','--no-default-features','--features',features,'--bin','ai-security-platform'], check=True)
PY
