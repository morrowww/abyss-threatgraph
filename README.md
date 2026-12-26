# ABYSS-THREATGRAPH

> **Defensive Cloud/IAM Attack-Path Modeling, Shortest-Path Risk Analysis & Minimum Chokepoint Remediation Engine** — with a Matrix Graph Web UI.

```mermaid
flowchart LR
    IAM["IAM / Network Trust Graph"] --> Dijk["Dijkstra Risk-Weighted Path Finder"]
    IAM --> Cut["Chokepoint Edge Coverage Ranker"]
    Dijk & Cut --> UI["Matrix Topology Web UI / JSON"]
```

## Capabilities

- **Risk-Weighted Path Computation**: Uses Dijkstra's algorithm to rank the lowest-friction exposure chains from external edges to crown-jewel assets.
- **Chokepoint Remediation**: Identifies single misconfigured trust edges whose revocation severs up to 100% of blast-radius paths.
- **Matrix Graph Web UI**: Canvas visualizer highlighting external entry points, intermediate IAM pivot roles, and critical crown jewels.

## Quick Start

```bash
python3 abyss_graph.py
python3 abyss_graph.py --ui --port 8445
python3 -m unittest -v
```

## License

MIT
