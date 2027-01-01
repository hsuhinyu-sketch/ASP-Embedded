"""Check synthetic trace and summarize the legacy journal without copying payloads."""
import collections
import gzip
import hashlib
import json
from pathlib import Path

fixtures = Path(__file__).parent / "fixtures"
manifest = json.loads((fixtures / "manifest.json").read_text())
data = (fixtures / manifest["file"]).read_bytes()
if (hashlib.sha256(data).hexdigest() != manifest["sha256"]
        or len(data.splitlines()) != manifest["records"]):
    raise ValueError("fixture integrity")

counts = collections.Counter()
with gzip.open("benchmarks/arch_round3/results/release/tool.audit.gz") as source:
    for line in source:
        row = json.loads(line)
        if row["version"] != 1 or not {"sequence", "millis", "event"} <= row.keys():
            raise ValueError("unexpected legacy journal envelope")
        event = row["event"]
        if not {"requestId", "kind", "sequence", "details"} <= event.keys():
            raise ValueError("unexpected legacy timeline")
        counts[event["kind"]] += 1
if counts != {"authorization": 8520}:
    raise ValueError("reference mismatch")
print(json.dumps({"legacy_types": counts, "fixture_records": manifest["records"]}))
