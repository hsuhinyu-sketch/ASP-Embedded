#!/usr/bin/env bash
# Isolated source tree for the rejected candidate. Never patch the live workspace.
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch455
sha256sum --quiet -c "$d/retained.sha256"
dst=$(mktemp -d "$PWD/target/arch455-source-XXXXXXXX")
mkdir -p "$dst/$d"
cp -a .cargo Cargo.toml Cargo.lock rust-toolchain.toml crates schema examples "$dst/"
cp "$d/build.sh" "$dst/$d/"
git apply --directory="${dst#"$PWD/"}" "$d/candidate.patch"
(cd "$dst" && echo "11d167a113abebca632b178f9daa893314a52452973ecd4e85062f900d9e1353  crates/gateway/runtime/src/execution_journal.rs" | sha256sum --quiet -c -)
echo "$dst"
