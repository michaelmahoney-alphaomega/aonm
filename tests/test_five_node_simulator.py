import unittest
from simulations.five_node import run_scenarios, FiveNodeSimulator

class FiveNodeSimulationTests(unittest.TestCase):
    def test_scenarios(self):
        results=run_scenarios()
        self.assertEqual(len(results),6)
    def test_three_voter_quorum(self):
        with FiveNodeSimulator() as sim:
            self.assertEqual(sim.membership.quorum_size,2)
            self.assertEqual({n for n,s in sim.nodes.items() if s.manager._self().can_control},{'A','B'})
