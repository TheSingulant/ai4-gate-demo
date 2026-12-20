"""Repository rules: no em dashes, no committed key material."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".json", ".toml", ".html", ".txt", ""}


def tracked_files():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        files = [ROOT / line for line in out.splitlines() if line]
    except (OSError, subprocess.CalledProcessError):
        files = []
    if not files:  # not a git checkout: scan the tree
        files = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and "venv" not in p.parts]
    return [p for p in files if p.suffix in TEXT_SUFFIXES and p.is_file()]


def test_no_em_or_en_dashes():
    offenders = [str(p.relative_to(ROOT)) for p in tracked_files()
                 if "\u2014" in p.read_text(encoding="utf-8", errors="ignore")
                 or "\u2013" in p.read_text(encoding="utf-8", errors="ignore")]
    assert offenders == []


def test_no_private_keys_committed():
    marker = "BEGIN " + "PRIVATE KEY"
    assert [p for p in tracked_files() if marker in p.read_text(encoding="utf-8", errors="ignore")] == []
