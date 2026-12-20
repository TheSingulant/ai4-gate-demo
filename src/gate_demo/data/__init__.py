"""Sample files shipped with the package.

``tenants/`` holds byte-identical copies of ``examples/tenants/*.json`` for the
two scripted demonstrations, so they also run from an installed wheel, where
the repository's ``examples`` folder does not exist. A test keeps the copies
identical.
"""
from __future__ import annotations

from pathlib import Path

TENANTS = Path(__file__).resolve().parent / "tenants"


def sample_tenant(name: str) -> Path:
    """Path of a packaged sample tenant file, for example ``acme-example.json``."""
    return TENANTS / name
