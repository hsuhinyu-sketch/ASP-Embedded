#!/usr/bin/env bash
# R3 Linux jemalloc deployment profile. Applied only to the gateway.
set -eu
export MALLOC_CONF=dirty_decay_ms:250,muzzy_decay_ms:0
exec "$(dirname "$0")/bin/r3" "$@"
