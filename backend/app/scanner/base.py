"""Small shared types for scanner modules."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class RawFinding:
    """A finding produced by a scanner module before it is saved to the database."""

    vuln_type: str
    severity: str
    location: str
    description: str


def severity_rank(severity: str) -> int:
    """Sort key: critical first, then high, medium, low."""
    return SEVERITY_ORDER.get(severity.lower(), 9)
