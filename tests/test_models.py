import unittest
from network_monitor.models import MemberInfo, ZoneMembership
class TestMembership(unittest.TestCase):
    def test_quorum(self):
        members = tuple(MemberInfo(str(i), '127.0.0.1', 8500, i < 3, i < 2) for i in range(5))
        self.assertEqual(ZoneMembership('z', 1, members).quorum_size, 2)
    def test_controller_must_vote(self):
        with self.assertRaises(ValueError):
            MemberInfo('a', '127.0.0.1', 8500, False, True)
