"""Compatibility import: the path engine lives in `services/attackgraph/paths.py`."""

from app.services.attackgraph.paths import (
    AttackPathSummary,
    PathExample,
    summarize_attack_paths,
)

__all__ = ["AttackPathSummary", "PathExample", "summarize_attack_paths"]
