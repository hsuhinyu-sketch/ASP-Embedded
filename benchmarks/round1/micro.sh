#!/bin/bash
set -euo pipefail
# Compile as an additional binary in a disposable workspace, preserving the release profile.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r Cargo.toml Cargo.lock crates .cargo "$tmp/"
app="$tmp/crates/gateway/app"
cp benchmarks/micro.rs "$app/src/bin/micro.rs"
sed -n '/^pub(crate) fn identity_from_claims(/,/^}/p; /^fn string_claim(/,/^}/p' crates/gateway/runtime/src/security.rs > "$app/src/bin/mapping.rs"
mv "$app/src/bin/mapping.rs" "$app/src/mapping.rs"
sed -i 's|"mapping.rs"|"../mapping.rs"|' "$app/src/bin/micro.rs"
sed -i '/^\[dependencies\]/a security-pipeline = { path = "../../security/pipeline" }\nchrono.workspace = true' "$app/Cargo.toml"
cargo build --manifest-path "$tmp/Cargo.toml" --target-dir "$PWD/target" --release --offline -p ai-security-platform-app --bin micro
