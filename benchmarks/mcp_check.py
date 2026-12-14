"""Exercise the normal protected-tool flow. Store status and diagnostic categories only."""
import json, sys, time
from pathlib import Path
sys.path.insert(0,'tests/protocol')
import mcp_remote_security as remote
import mcp_wire_profile as wire

wire.BINARY=Path(sys.argv[1]).resolve()
case=remote.RemoteSecurity()
try:
    case.setUp()
    case.high_risk()
    case.start()
    for i in range(int(sys.argv[2])):
        reply=case.request()
        row=dict(i=i,status=reply[0],consumed=len(case.server.consumed))
        if reply[0]!=200:
            log=(case.directory/'gateway.log').read_text()[-8000:]
            row['categories']=[s for s in ('capability response exceeds or mismatches approval','capability response expiresAt','security:capability-broker','security:configuration','remote security worker limit reached','tool-approval','denied') if s in log]
            row['last_calls']=[p for p,_ in case.authority.calls[-5:]]
        print(json.dumps(row),flush=True)
finally:
    case.doCleanups()
