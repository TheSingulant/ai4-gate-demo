import importlib
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

# While this package lives inside the Gate repository, the Gate's source is
# two levels up. Put it on the path so the cross-check against it always runs
# here instead of depending on a separate install.
_GATE_SRC = ROOT.parents[1] / "src"
if (_GATE_SRC / "gate_demo" / "canonical.py").is_file():
    sys.path.insert(0, str(_GATE_SRC))


def require_for_crosscheck(module: str):
    """Import a cross-check dependency.

    With AI4_RECEIPTS_REQUIRE_CROSSCHECK=1 (set in CI) a missing dependency is
    a failure. Otherwise the test is skipped with a visible reason.
    """
    try:
        return importlib.import_module(module)
    except Exception as exc:
        if os.getenv("AI4_RECEIPTS_REQUIRE_CROSSCHECK") == "1":
            pytest.fail(f"cross-check dependency {module!r} is required but unavailable: {exc}")
        pytest.skip(f"cross-check dependency {module!r} is not installed")
