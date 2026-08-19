"""
Graph-based lateral-movement analysis.

Builds a live directed graph of host-to-host interactions (who talked to whom, over
what, how much) and scores each host by how "central" it looks: degree centrality
(talking to unusually many peers), betweenness centrality (sitting on the shortest
path between many other host pairs — the classic pivot signature), and PageRank
(being disproportionately "important" in the traffic graph). A host that starts
scoring high here is showing the *shape* of lateral movement even when any single
flow it's involved in looks unremarkable on its own — this feeds the 20% Graph
weight in the risk engine.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import networkx as nx


@dataclass
class LateralMovementScore:
    host: str
    degree_centrality: float
    betweenness_centrality: float
    pagerank: float
    composite: float


class LateralMovementGraph:
    def __init__(self, decay_seconds: float = 900.0):
        self._graph = nx.DiGraph()
        self.decay_seconds = decay_seconds

    def record_flow(self, src: str, dst: str, *, weight: float = 1.0, threat: bool = False) -> None:
        now = time.time()
        if self._graph.has_edge(src, dst):
            edge = self._graph[src][dst]
            edge["weight"] += weight
            edge["last_seen"] = now
            if threat:
                edge["threat_count"] = edge.get("threat_count", 0) + 1
        else:
            self._graph.add_edge(
                src, dst, weight=weight, last_seen=now,
                threat_count=1 if threat else 0,
            )

    def prune_stale(self) -> None:
        cutoff = time.time() - self.decay_seconds
        stale = [(u, v) for u, v, d in self._graph.edges(data=True) if d["last_seen"] < cutoff]
        self._graph.remove_edges_from(stale)
        self._graph.remove_nodes_from(list(nx.isolates(self._graph)))

    def score(self, host: str) -> LateralMovementScore:
        if host not in self._graph or self._graph.number_of_nodes() < 2:
            return LateralMovementScore(host, 0.0, 0.0, 0.0, 0.0)

        n = self._graph.number_of_nodes()
        degree = nx.degree_centrality(self._graph).get(host, 0.0)

        try:
            # Unweighted: betweenness is about topological position (how many
            # shortest paths pivot through this host), not raw traffic volume.
            betweenness = nx.betweenness_centrality(self._graph).get(host, 0.0)
        except Exception:
            betweenness = 0.0

        try:
            # Weighted: PageRank uses flow volume as an "importance" signal.
            pagerank = nx.pagerank(self._graph, weight="weight").get(host, 0.0)
        except Exception:
            pagerank = 0.0

        # PageRank values sum to 1 across all nodes, so scale by n to center a
        # "typical" node near 1.0 before blending with the other [0,1] signals.
        pagerank_scaled = min(pagerank * n, 1.0)
        composite = min(1.0, 0.40 * degree + 0.35 * betweenness + 0.25 * pagerank_scaled)

        return LateralMovementScore(
            host=host,
            degree_centrality=round(degree, 4),
            betweenness_centrality=round(betweenness, 4),
            pagerank=round(pagerank, 4),
            composite=round(composite, 4),
        )

    @property
    def node_count(self) -> int:
        return self._graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self._graph.number_of_edges()
