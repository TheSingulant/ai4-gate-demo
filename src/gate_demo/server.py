"""Run the gate API and UI locally: ``python -m gate_demo.server`` (http://127.0.0.1:8000)."""

from __future__ import annotations

import argparse
import os

from gate_demo.api import create_app
from gate_demo.config import build_authorizer
from gate_demo.gate import Gate
from gate_demo.planner import make_planner
from gate_demo.workspace import Workspace


def build_app():
    env = dict(os.environ)
    gate = Gate(build_authorizer(env), Workspace.create())
    return create_app(gate, planner_factory=lambda: make_planner(env))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the gate demo server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    import uvicorn

    uvicorn.run(build_app(), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
