import tempfile
from pathlib import Path
import unittest
from rotate import fcntl, rotate


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name)/'current'
        data = (Path(__file__).parents[2]/'dispatch/results/20261227-local/probe/multi.jsonl')
        self.source.write_bytes(data.read_bytes())
        self.source.chmod(0o600)

    def test_dry_run_then_rotate_without_overwrite(self):
        raw=self.source.read_bytes()
        result=rotate(self.source)
        self.assertEqual(self.source.read_bytes(),raw)
        archived=rotate(self.source, True)
        self.assertEqual(archived['sha256'],result['sha256'])
        self.assertEqual((self.source.parent/archived['archive']/'journal.jsonl').read_bytes(),raw)
        self.assertFalse(self.source.exists())
        self.source.write_bytes(raw)
        self.source.chmod(0o600)
        with self.assertRaises(FileExistsError):
            rotate(self.source, True)

    def test_live_and_truncated_sources_stay_in_place(self):
        with self.source.open() as f:
            fcntl.flock(f,fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                rotate(self.source, True)
        self.source.write_bytes(self.source.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            rotate(self.source, True)
        self.assertTrue(self.source.exists())


if __name__=='__main__':
    unittest.main()
