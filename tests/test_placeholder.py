from pathlib import Path


def test_repository_contains_topology_and_rules():
    assert Path('input/topology.yaml').exists()
    assert Path('config/rules.yaml').exists()
