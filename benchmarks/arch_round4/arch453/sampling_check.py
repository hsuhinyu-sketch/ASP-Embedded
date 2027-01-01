"""Supplemental diagnostics, including negative observations on slower builds."""
import json
import os
from pathlib import Path
import sys
import unittest
import tempfile
import time
sys.path.insert(0,'tests/protocol')
import sampling_profile as sp

assert __debug__
sp.BINARY = str(Path(sys.argv[1]).resolve())
dest = Path(sys.argv[2]).resolve()
assert not dest.exists()
tmp = tempfile.TemporaryDirectory()
ledger = Path(tmp.name) / "events"
os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(ledger)


class Check(sp.Sampling):
    def runTest(self):
        self.start()
        task = self.task(capabilities={})
        start = time.monotonic()
        status, _, replies = self.result(task)
        print(json.dumps(dict(elapsed=time.monotonic()-start, status=status, calls=self.server.calls,
                              answers=len(self.server.answers), models=len(self.server.model_requests))))
        self.assertEqual(status, 200)
        self.assertEqual(len(self.server.answers), 1)
        self.assertTrue(any(v.get('result', {}).get('content', [{}])[0].get('text') == 'sampled' for v in replies))


result = unittest.TextTestRunner().run(Check())
if ledger.exists():
    dest.write_bytes(ledger.read_bytes())
tmp.cleanup()
assert result.wasSuccessful() and not result.skipped
