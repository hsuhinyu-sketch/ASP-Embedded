import sys
import unittest
sys.path.insert(0, 'tests/protocol')
from mcp_remote_security import earliest_expiry


class Expiry(unittest.TestCase):
    def test_fractional_precision(self):
        approval = '2026-12-14T00:00:00.123Z'
        later = '2026-12-14T00:00:00.123456+00:00'
        self.assertEqual(min(later, approval), later)  # Round 1 string comparison
        self.assertEqual(earliest_expiry(later, approval), approval)

    def test_timezone_offsets(self):
        earlier = '2026-12-14T08:00:00+08:00'
        self.assertEqual(earliest_expiry(earlier, '2026-12-14T00:00:01Z'), earlier)


if __name__ == '__main__':
    unittest.main()
