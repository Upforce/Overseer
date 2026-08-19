"""Neo4j-backed host-interaction graph mirror — activated only when
OVERSEER_NEO4J_URI is set. Mirrors edges recorded in the in-process
LateralMovementGraph (overseer/graph/lateral_movement.py) so the attack-path
graph survives restarts and can be queried/visualized outside the running
process. The in-memory graph remains the source of truth for live scoring —
this is best-effort persistence, not on the scoring hot path."""
from __future__ import annotations


class Neo4jGraphStore:
    name = "neo4j"

    def __init__(self, uri: str, user: str, password: str | None):
        from neo4j import GraphDatabase

        self._driver = GraphDatabase.driver(uri, auth=(user, password or ""))

    def record_flow(self, src: str, dst: str, *, weight: float = 1.0, threat: bool = False) -> None:
        query = (
            "MERGE (a:Host {ip: $src}) "
            "MERGE (b:Host {ip: $dst}) "
            "MERGE (a)-[r:TALKS_TO]->(b) "
            "ON CREATE SET r.weight = $weight, r.threat_count = $threat_count "
            "ON MATCH SET r.weight = r.weight + $weight, "
            "  r.threat_count = r.threat_count + $threat_count"
        )
        try:
            with self._driver.session() as session:
                session.run(query, src=src, dst=dst, weight=weight, threat_count=1 if threat else 0)
        except Exception:
            pass

    def healthy(self) -> bool:
        try:
            self._driver.verify_connectivity()
            return True
        except Exception:
            return False

    def close(self) -> None:
        self._driver.close()
