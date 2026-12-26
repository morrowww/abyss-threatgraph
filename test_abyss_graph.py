import unittest

from abyss_graph import build_demo_topology


class TestAbyssThreatGraph(unittest.TestCase):
    def test_chokepoint_identifies_crown_jewel_cut_edge(self):
        g, entries, jewels = build_demo_topology()
        rep = g.compute_chokepoints(entries, jewels)
        self.assertGreaterEqual(rep["total_attack_paths"], 3)
        top_edge = rep["recommended_chokepoint_edges"][0]
        self.assertEqual(top_edge["edge"], "shared-ops-role -> prod-kms-vault")
        self.assertEqual(top_edge["coverage_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
