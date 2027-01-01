#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=benchmarks/arch_round4/arch454
if [[ ${1:-} == --review ]]; then
 r=${2:-$d/results/main}
else
 source "$d/preflight.sh"
 mkdir -p "$d/results"
 r=$(mktemp -d "$d/results/replay-XXXXXXXX")
 echo "$r"
 export TMPDIR=/tmp
 { python3 -B -c 'import tempfile; print(tempfile.gettempdir())'
   findmnt -T /tmp -o SOURCE,FSTYPE,TARGET
   findmnt -T "$r" -o SOURCE,FSTYPE,TARGET
 } >"$r/host-filesystem.txt"
 test "$(findmnt -n -T /tmp -o FSTYPE)" = tmpfs
 bash "$d/steady.sh" "$r"
 bash "$d/compare.sh" "$r"
 bash "$d/compare.sh" "$r/disk" disk
fi
status=0
for mode in main disk; do
 path=$r
 if [[ $mode == disk ]]; then path=$r/disk; fi
 code=0
 python3 -B "$d/review.py" "$path" "$mode" || code=$?
 if ((code==2)); then status=2; elif ((code)); then exit "$code"; fi
done
exit "$status"
