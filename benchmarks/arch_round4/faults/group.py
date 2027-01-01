"""Repeat the same libtest filters with and without the subprocess logging fixture."""
from pathlib import Path
import json,subprocess,sys
binary = sys.argv[1]
listener = 'proxy::gateway::tests::'
spawn = 'proxy::httpproxy::egress_mapping_tests::debug_logging_omits_credentials_without_changing_forwarded_request'
for i in range(100):
    for paired in [False, True] if i%2==0 else [True, False]:
        tests = [listener,spawn] if paired else [listener]
        p = subprocess.run([binary, *tests],capture_output=True,text=True,timeout=15)
        assert 'single_listener_removal_releases_port' in p.stdout and (spawn in p.stdout)==paired
        print(json.dumps(dict(rep=i,paired=paired,code=p.returncode,reason=p.stdout[-800:] if p.returncode else '')),flush=True)
        assert not p.returncode or 'AddrInUse' in p.stdout, p.stderr
