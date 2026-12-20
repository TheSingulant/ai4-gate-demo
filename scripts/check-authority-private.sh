#!/bin/sh
# Offline private-package integration check: trusted clean SHA-pinned checkouts.
# Usage: sh scripts/check-authority-private.sh /trusted/ai4-constrain /trusted/singulant-proof
# No keys, RPC, remote API, wallet, token operation, or paid provider call.
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: sh scripts/check-authority-private.sh /absolute/ai4-constrain /absolute/singulant-proof" >&2
  exit 2
fi
constrain=$1
proof=$2
gate_root=$(pwd -P)

for root in "$constrain" "$proof"; do
  if [ ! -d "$root" ] || [ "${root#/}" = "$root" ]; then
    echo "Require two absolute paths to trusted Git checkouts" >&2
    exit 2
  fi
  if [ "$(git -C "$root" rev-parse --is-inside-work-tree 2>/dev/null)" != "true" ]; then
    echo "Private dependency path is not a Git checkout" >&2
    exit 2
  fi
  canonical_root=$(cd "$root" && pwd -P)
  git_root=$(git -C "$root" rev-parse --show-toplevel)
  if [ "$canonical_root" != "$(cd "$git_root" && pwd -P)" ]; then
    echo "Private dependency path is not repository root" >&2
    exit 2
  fi
  if [ -n "$(git -C "$root" status --porcelain --untracked-files=all)" ]; then
    echo "Private dependency checkout is not clean; refusing" >&2
    exit 1
  fi
done

constrain_sha=$(git -C "$constrain" rev-parse HEAD)
proof_sha=$(git -C "$proof" rev-parse HEAD)
if [ "$constrain_sha" != "0f07169345e0221dae1d3714efef7527436d3d2a" ] || \
   [ "$proof_sha" != "bb930a45b42308116915ce5fb4b785e22f2df28c" ]; then
  echo "Reviewed private package pins differ; refusing" >&2
  exit 1
fi

# Explicitly run in a fresh, trusted Python 3.11/3.12 environment with vetted
# dependencies already installed. This script deliberately does NOT install,
# fetch, execute unreviewed code or authenticate to remote services.
export AI4_CHECKED_CONSTRAIN_SHA="$constrain_sha"
export AI4_CHECKED_PROOF_SHA="$proof_sha"
export AI4_REVIEWED_CONSTRAIN_PATH="$constrain"
export AI4_REVIEWED_PROOF_PATH="$proof"
export PYTHONPATH="$gate_root/src:$gate_root/packages/ai4-receipts/src:$constrain:$proof/src"
python - <<'PY'
import importlib
import os
import sys
from pathlib import Path

if sys.version_info[:2] not in ((3, 11), (3, 12)):
    raise SystemExit("Requires reviewed Python 3.11 or 3.12 runtime")
paths = {
    "ai4.constrain": Path(os.environ["AI4_REVIEWED_CONSTRAIN_PATH"]) / "ai4" / "constrain",
    "singulant_proof.metering.ledger": Path(os.environ["AI4_REVIEWED_PROOF_PATH"]) / "src" / "singulant_proof" / "metering",
    "gate_demo.authority_pilot": Path.cwd() / "src" / "gate_demo",
}
for module_name, expected_parent in paths.items():
    module = importlib.import_module(module_name)
    actual = Path(module.__file__).resolve()
    expected = expected_parent.resolve()
    if not actual.is_relative_to(expected):
        raise SystemExit(f"{module_name} did not resolve to SHA-pinned source: {actual}")
from gate_demo.pinned_deps import PINS, verify_pinned_dependencies
shas = {"ai4-constrain": os.environ["AI4_CHECKED_CONSTRAIN_SHA"],
        "singulant-proof": os.environ["AI4_CHECKED_PROOF_SHA"]}
for pin in PINS:
    if shas[pin.project] != pin.commit:
        raise SystemExit(f"{pin.project}: script pin and code pin disagree")
verify_pinned_dependencies()
print("PRECHECK PASS: exact reviewed Git SHAs, module origins and file fingerprints", flush=True)
PY

export AI4_AUTHORITY_REAL_INTEGRATION=1
python -m pytest -q tests/test_authority_real_integration.py
