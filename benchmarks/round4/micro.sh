#!/bin/bash
# Use Cargo's exact release artifacts. No workspace source modifications or
# independent dependency resolution, including for the private mapping helpers.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp benchmarks/micro.rs "$tmp/main.rs"
sed -n '/^pub(crate) fn identity_from_claims(/,/^}/p; /^fn string_claim(/,/^}/p' crates/gateway/runtime/src/security.rs > "$tmp/mapping.rs"
cat > "$tmp/Cargo.toml" <<'TOML'
[workspace]
[package]
name = "asp-micro"
edition = "2024"
version = "0.1.0"
[[bin]]
name = "micro"
path = "main.rs"
[profile.release]
lto = true
codegen-units = 1
strip = true
TOML
python3 - "$tmp" <<'PY'
import sys, json, subprocess
from pathlib import Path
tmp=Path(sys.argv[1])
deps=Path('target/round2-fat/release/deps').resolve()
required={'ai_security_platform_runtime','chrono','security_pipeline','security_audit','serde_json'}
libs={}
flags=['-L','dependency='+str(deps)]
for entry in map(json.loads,open('benchmarks/round4/results/artifacts.jsonl')):
    for path in entry.get('linked_paths',[]):
        flags+=['-L',path]
    name=entry.get('target',{}).get('name')
    if name in required and entry['profile']['opt_level']=='3':
        for f in entry['filenames']:
            if f.endswith('.rlib') and Path(f).parent==deps:
                libs[name]=f
assert set(libs)==required,libs.keys()
for name,path in libs.items():
    flags+=['--extern',name+'='+path]
subprocess.run(['cargo','rustc','--manifest-path',str(tmp/'Cargo.toml'),'--release','--offline','--bin','micro','--',*flags],check=True)
PY
cp "$tmp/target/release/micro" benchmarks/round4/bin/micro
