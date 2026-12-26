#!/usr/bin/env python3
"""
ABYSS-THREATGRAPH // Defensive Cloud/IAM Attack-Path Modeling,
Shortest-Path Risk Analysis & Minimum Chokepoint Remediation Engine.
"""

from __future__ import annotations

import argparse
import heapq
import http.server
import json
import os
import socketserver
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class GraphEdge:
    src: str
    dst: str
    relation: str
    risk_cost: int  # Lower cost = easier/riskier edge to traverse


class ThreatGraphAnalyzer:
    """Models IAM/network trust relationships and computes critical defensive chokepoints."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, str]] = {}
        self.edges: List[GraphEdge] = []
        self._adj: Dict[str, List[GraphEdge]] = defaultdict(list)

    def add_node(self, node_id: str, kind: str, tier: str = "standard") -> None:
        self.nodes[node_id] = {"id": node_id, "kind": kind, "tier": tier}

    def add_edge(self, src: str, dst: str, relation: str, risk_cost: int = 10) -> None:
        edge = GraphEdge(src=src, dst=dst, relation=relation, risk_cost=max(1, risk_cost))
        self.edges.append(edge)
        self._adj[src].append(edge)

    def shortest_path(self, start: str, target: str) -> Optional[Tuple[int, List[str]]]:
        """Dijkstra lowest-cost path from exposure entry point to crown jewel."""
        pq: List[Tuple[int, str, List[str]]] = [(0, start, [start])]
        best: Dict[str, int] = {start: 0}
        while pq:
            cost, cur, path = heapq.heappop(pq)
            if cur == target:
                return cost, path
            if cost > best.get(cur, 10**9):
                continue
            for edge in self._adj.get(cur, []):
                nc = cost + edge.risk_cost
                if nc < best.get(edge.dst, 10**9):
                    best[edge.dst] = nc
                    heapq.heappush(pq, (nc, edge.dst, path + [edge.dst]))
        return None

    def all_simple_paths(self, start: str, target: str, max_depth: int = 8) -> List[List[str]]:
        results: List[List[str]] = []

        def dfs(cur: str, path: List[str]) -> None:
            if len(path) > max_depth:
                return
            if cur == target:
                results.append(list(path))
                return
            for edge in self._adj.get(cur, []):
                if edge.dst not in path:
                    path.append(edge.dst)
                    dfs(edge.dst, path)
                    path.pop()

        dfs(start, [start])
        return results

    def compute_chokepoints(self, entry_nodes: List[str], crown_jewels: List[str]) -> Dict[str, Any]:
        all_paths: List[List[str]] = []
        shortest_summary: List[Dict[str, Any]] = []
        for s in entry_nodes:
            for t in crown_jewels:
                sp = self.shortest_path(s, t)
                if sp:
                    shortest_summary.append({"entry": s, "crown_jewel": t, "risk_cost": sp[0], "path": sp[1]})
                all_paths.extend(self.all_simple_paths(s, t))

        edge_freq: Counter = Counter()
        node_freq: Counter = Counter()
        for p in all_paths:
            for n in p[1:-1]:
                node_freq[n] += 1
            for a, b in zip(p, p[1:]):
                edge_freq[f"{a} -> {b}"] += 1

        top_edges = [
            {"edge": k, "paths_severed": v, "coverage_pct": round((v / len(all_paths)) * 100, 1)}
            for k, v in edge_freq.most_common(5)
        ] if all_paths else []

        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "total_attack_paths": len(all_paths),
            "shortest_paths": shortest_summary,
            "recommended_chokepoint_edges": top_edges,
            "critical_intermediate_nodes": [{"node": k, "path_hits": v} for k, v in node_freq.most_common(5)],
            "nodes": list(self.nodes.values()),
            "edges": [asdict(e) for e in self.edges],
        }


def build_demo_topology() -> Tuple[ThreatGraphAnalyzer, List[str], List[str]]:
    g = ThreatGraphAnalyzer()
    g.add_node("internet-edge", "Entry", "external")
    g.add_node("ci-runner-role", "IAMRole", "workload")
    g.add_node("dev-bastion", "Compute", "workload")
    g.add_node("shared-ops-role", "IAMRole", "privileged")
    g.add_node("artifact-bucket", "Storage", "standard")
    g.add_node("prod-kms-vault", "CrownJewel", "critical")

    g.add_edge("internet-edge", "dev-bastion", "EXPOSED_PORT", 12)
    g.add_edge("internet-edge", "ci-runner-role", "OIDC_WILDCARD_TRUST", 8)
    g.add_edge("dev-bastion", "shared-ops-role", "INSTANCE_PROFILE", 10)
    g.add_edge("ci-runner-role", "shared-ops-role", "STS_ASSUME_ROLE", 6)
    g.add_edge("ci-runner-role", "artifact-bucket", "S3_WRITE", 15)
    g.add_edge("artifact-bucket", "shared-ops-role", "BUILD_TRIGGER", 14)
    g.add_edge("shared-ops-role", "prod-kms-vault", "KMS_ADMIN_POLICY", 5)
    return g, ["internet-edge"], ["prod-kms-vault"]


def serve_graph_ui(report: Dict[str, Any], port: int) -> None:
    web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
    payload = json.dumps(report).encode("utf-8")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=web_dir, **kwargs)

        def do_GET(self):
            if self.path == "/api/graph":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            super().do_GET()

    print(f"\033[38;2;0;255;120m[ABYSS-THREATGRAPH] Matrix Attack-Path UI at http://127.0.0.1:{port}\033[0m")
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        httpd.serve_forever()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Abyss-ThreatGraph — IAM/Network Attack-Path & Chokepoint Analyzer")
    parser.add_argument("--ui", action="store_true")
    parser.add_argument("--port", type=int, default=8445)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    g, entries, jewels = build_demo_topology()
    report = g.compute_chokepoints(entries, jewels)
    if args.ui:
        serve_graph_ui(report, args.port)
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print("\033[38;2;0;255;120mABYSS-THREATGRAPH v1.3 // ATTACK-PATH & CHOKEPOINT REMEDIATION ENGINE\033[0m")
        print(f"Topology: {report['node_count']} nodes, {report['edge_count']} edges | Total Paths to Crown Jewels: {report['total_attack_paths']}")
        for sp in report["shortest_paths"]:
            print(f"  SHORTEST PATH (cost={sp['risk_cost']}): {' -> '.join(sp['path'])}")
        print("Top Defensive Chokepoints (Revoke 1 edge to sever maximum blast radius):")
        for cp in report["recommended_chokepoint_edges"][:3]:
            print(f"  [CHOKEPOINT] {cp['edge']} — severs {cp['paths_severed']}/{report['total_attack_paths']} paths ({cp['coverage_pct']}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
