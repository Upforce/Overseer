from overseer.graph import LateralMovementGraph


def test_hub_host_scores_higher_than_a_leaf():
    graph = LateralMovementGraph()
    hub = "10.0.0.1"
    for i in range(2, 9):
        graph.record_flow(hub, f"10.0.0.{i}")

    assert graph.score(hub).composite > graph.score("10.0.0.2").composite


def test_unknown_host_scores_zero():
    graph = LateralMovementGraph()
    graph.record_flow("10.0.0.1", "10.0.0.2")
    assert graph.score("10.0.0.99").composite == 0.0


def test_prune_stale_removes_old_edges():
    graph = LateralMovementGraph(decay_seconds=0.0)
    graph.record_flow("10.0.0.1", "10.0.0.2")
    assert graph.edge_count == 1
    graph.prune_stale()
    assert graph.edge_count == 0
