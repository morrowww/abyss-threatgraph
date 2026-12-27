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

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.2.0`** | `2026-01` | Improved minimum-cut chokepoint blast-radius ranking and upgraded Matrix Web Graph visualization controls. |
| **`v1.7.0`** | `2024-07` | Added automated IAM remediation planner identifying the fewest edge removals required to sever crown-jewel attack paths. |
| **`v1.2.0`** | `2023-05` | Launched interactive Matrix Web UI rendering weighted lateral-movement graphs and shortest-path highlights. |
| **`v1.0.0`** | `2022-03` | First stable release: Dijkstra weighted attack-path solver across IAM roles, network segments, and privilege-escalation edges. |
| **`v0.5.0`** | `2021-05` | Added multi-hop blast-radius reachability scoring and JSON graph import/export. |
| **`v0.1.0`** | `2020-09` | Initial directed-graph IAM/network trust-relationship parser prototype. |

## License

MIT
