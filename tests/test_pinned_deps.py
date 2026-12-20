"""The referee runs only on the exact reviewed versions of its two private packages."""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import pytest

from gate_demo import pinned_deps
from gate_demo.pinned_deps import (
    PINS, DependencyPinError, Pin, check_pin, project_fingerprint, project_folders,
    source_fingerprint, verify_pinned_dependencies,
)

ROOT = Path(__file__).resolve().parents[1]


def _package(root, files):
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


BASE = {"__init__.py": b"", "core.py": b"x = 1\n", "data/rules.json": b"{}", "sub/__init__.py": b"",
        "sub/more.py": b"y = 2\n"}


def test_fingerprint_is_stable_and_ignores_caches_docs_and_markers(tmp_path):
    one = _package(tmp_path / "one", BASE)
    two = _package(tmp_path / "two", dict(reversed(list(BASE.items()))))
    assert source_fingerprint(one) == source_fingerprint(two)
    assert source_fingerprint(one)[0] == 5
    _package(one, {"__pycache__/core.cpython-311.pyc": b"junk", "sub/__pycache__/x.pyc": b"junk",
                   "README.md": b"docs", "py.typed": b"", "notes.rst": b"docs"})
    assert source_fingerprint(one) == source_fingerprint(two)


@pytest.mark.parametrize("change", [
    {"core.py": b"x = 2\n"},                      # edited code
    {"data/rules.json": b'{"allow": true}'},      # edited behaviour data
    {"extra.py": b""},                            # added file
    {"sub/more.py": None},                        # removed file
    {"data/rubric.yaml": b"a: 1\n"},
    {"data/prompt.txt": b"hello"},
])
def test_any_change_to_code_or_data_changes_the_fingerprint(tmp_path, change):
    before = source_fingerprint(_package(tmp_path / "a", BASE))
    files = dict(BASE)
    for name, data in change.items():
        if data is None:
            files.pop(name)
        else:
            files[name] = data
    assert source_fingerprint(_package(tmp_path / "b", files)) != before


def test_moving_bytes_between_files_or_renaming_changes_the_fingerprint(tmp_path):
    a = source_fingerprint(_package(tmp_path / "a", {"ab.py": b"c", "d.py": b""}))
    b = source_fingerprint(_package(tmp_path / "b", {"a.py": b"bc", "d.py": b""}))
    c = source_fingerprint(_package(tmp_path / "c", {"ab.py": b"", "d.py": b"c"}))
    assert len({a, b, c}) == 3


def test_missing_folder_is_refused(tmp_path):
    with pytest.raises(DependencyPinError):
        source_fingerprint(tmp_path / "absent")


def test_check_pin_reports_without_leaking_more_than_short_ids(tmp_path):
    folder = _package(tmp_path / "pkg", BASE)
    probe = Pin("demo", "a" * 40, ("demo",), 0, "")
    count, digest = project_fingerprint(probe, {"demo": folder})
    good = Pin("demo", "a" * 40, ("demo",), count, digest)
    check_pin(good, {"demo": folder})
    (folder / "core.py").write_bytes(b"x = 3\n")
    with pytest.raises(DependencyPinError) as caught:
        check_pin(good, {"demo": folder})
    message = str(caught.value)
    assert "demo is not the reviewed version aaaaaaa" in message and digest not in message


def test_every_package_of_a_project_is_covered(tmp_path):
    """A project that installs two packages is pinned as a whole (review defect D1)."""
    first = _package(tmp_path / "site" / "main_pkg", BASE)
    second = _package(tmp_path / "site" / "helper", {"__init__.py": b"", "util.py": b"z = 1\n"})
    probe = Pin("two", "b" * 40, ("main_pkg", "helper"), 0, "")
    folders = {"main_pkg": first, "helper": second}
    count, digest = project_fingerprint(probe, folders)
    pin = Pin("two", "b" * 40, ("main_pkg", "helper"), count, digest)
    assert count == 7
    check_pin(pin, folders)
    (second / "util.py").write_bytes(b"z = 2\n")             # a one-line edit in the second package
    with pytest.raises(DependencyPinError):
        check_pin(pin, folders)
    (second / "util.py").write_bytes(b"z = 1\n")
    check_pin(pin, folders)
    with pytest.raises(DependencyPinError):                   # a package left out
        check_pin(pin, {"main_pkg": first})
    with pytest.raises(DependencyPinError):                   # the two swapped
        check_pin(pin, {"main_pkg": second, "helper": first})
    moved = _package(tmp_path / "x" / "main_pkg", {"__init__.py": b"", "util.py": b"z = 1\n"})
    with pytest.raises(DependencyPinError):                   # a file moved from one package to the other
        check_pin(pin, {"main_pkg": moved, "helper": first})


def test_same_named_package_from_elsewhere_cannot_stand_in(tmp_path, monkeypatch):
    import sys
    real = tmp_path / "real"
    _package(real / "pinproj_a", {"__init__.py": b""})
    _package(real / "pinproj_b", {"__init__.py": b"", "util.py": b"z = 1\n"})
    other = tmp_path / "other"
    _package(other / "pinproj_b", {"__init__.py": b"", "util.py": b"z = 1\n"})   # same bytes, wrong place
    pin = Pin("proj", "c" * 40, ("pinproj_a", "pinproj_b"), 0, "")
    for name in ("pinproj_a", "pinproj_b"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.syspath_prepend(str(real))
    assert set(project_folders(pin)) == {"pinproj_a", "pinproj_b"}
    for name in ("pinproj_a", "pinproj_b"):
        sys.modules.pop(name, None)
    monkeypatch.syspath_prepend(str(other))                   # now pinproj_b resolves somewhere else
    with pytest.raises(DependencyPinError, match="side by side"):
        project_folders(pin)
    for name in ("pinproj_a", "pinproj_b"):
        sys.modules.pop(name, None)


def test_namespace_package_is_refused(tmp_path, monkeypatch):
    import sys
    (tmp_path / "pinproj_ns").mkdir()                         # a folder with no __init__.py
    (tmp_path / "pinproj_ns" / "mod.py").write_text("x = 1\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(DependencyPinError, match="regular package"):
        pinned_deps.package_dir("pinproj_ns")
    sys.modules.pop("pinproj_ns", None)


def test_pins_are_well_formed_and_match_every_written_pin():
    assert [(pin.project, pin.packages) for pin in PINS] == [
        ("ai4-constrain", ("ai4", "src")), ("singulant-proof", ("singulant_proof",))]
    script = (ROOT / "scripts" / "check-authority-private.sh").read_text(encoding="utf-8")
    pilot = (ROOT / "docs" / "authority-api-pilot.md").read_text(encoding="utf-8")
    runbook = (ROOT / "docs" / "authority-private-real-runbook.md").read_text(encoding="utf-8")
    for pin in PINS:
        assert re.fullmatch(r"[0-9a-f]{40}", pin.commit) and re.fullmatch(r"[0-9a-f]{64}", pin.sha256)
        assert pin.files > 0
        for text in (script, pilot, runbook):       # documents and code cannot drift apart silently
            assert pin.commit in text
    written = set(re.findall(r"\b[0-9a-f]{40}\b", script))
    assert written == {pin.commit for pin in PINS}


def test_real_packages_match_the_reviewed_pins(reviewed_private_packages):
    """Needs the two private packages; skipped where they are absent."""
    verify_pinned_dependencies()
    assert pinned_deps.main() == 0


def test_real_packages_with_one_changed_line_are_refused(tmp_path, reviewed_private_packages):
    """One edited line in ANY package of either project is caught, `src` included."""
    for pin in PINS:
        real = project_folders(pin)
        for victim in pin.packages:
            copies = {}
            for name, folder in real.items():
                copies[name] = tmp_path / pin.project / victim / name
                shutil.copytree(folder, copies[name], ignore=shutil.ignore_patterns("__pycache__"))
            check_pin(pin, copies)                               # the copies are the reviewed version
            target = sorted(copies[victim].rglob("*.py"))[-1]
            target.write_bytes(target.read_bytes() + b"\n# changed after review\n")
            with pytest.raises(DependencyPinError):
                check_pin(pin, copies)


def test_real_pins_cover_every_package_each_project_installs(reviewed_private_packages):
    """Where the packages are installed as distributions, compare with their own metadata."""
    from importlib import metadata

    checked = 0
    for pin in PINS:
        try:
            dist = metadata.distribution(pin.project)
        except metadata.PackageNotFoundError:
            continue                                             # on the path as a checkout: no metadata
        top = (dist.read_text("top_level.txt") or "").split()
        if top:
            assert sorted(top) == sorted(pin.packages), pin.project
            checked += 1
    if not checked:
        pytest.skip("packages are on the path as checkouts, so there is no install metadata to compare")


def test_constrain_really_imports_from_its_second_package(reviewed_private_packages):
    """Why `src` must be pinned: the checker's code imports from it."""
    import sys

    import ai4.constrain  # noqa: F401
    folders = project_folders(PINS[0])
    loaded = [name for name, module in sys.modules.items()
              if name.split(".")[0] == "src" and getattr(module, "__file__", None)
              and Path(module.__file__).resolve().is_relative_to(folders["src"])]
    assert loaded, "ai4.constrain no longer imports from src; revisit the pin's package list"


def test_real_start_refuses_an_unreviewed_dependency_and_creates_nothing(tmp_path, monkeypatch, reviewed_private_packages):
    from gate_demo import authority_server

    state = tmp_path / "state"
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)
    for name, value in {
        "AI4_AUTHORITY_API_KEY": "test-pilot-api-key-" + "X" * 40,
        "AI4_AUTHORITY_DB": str(state / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(state / "meter"),
        "AI4_AUTHORITY_SIGNING_KEY_FILE": str(state / "sign.key"),
        "AI4_AUTHORITY_METER_KEY_FILE": str(state / "meter.key"),
    }.items():
        monkeypatch.setenv(name, value)

    def wrong_version():
        raise DependencyPinError("ai4-constrain is not the reviewed version")

    with monkeypatch.context() as patch:
        patch.setattr(authority_server, "verify_pinned_dependencies", wrong_version)
        with pytest.raises(DependencyPinError):
            authority_server.create_from_environment()
    assert not state.exists()
    authority_server.create_from_environment()                   # the reviewed versions start normally
    assert state.exists()


# ---- hardening: nothing runs before the check; compiled extensions are refused ----------------

@pytest.mark.parametrize("planted", ["fast.so", "sub/fast.cpython-311-x86_64-linux-gnu.so",
                                     "win.pyd", "libx.so.1", "native.dylib", "x.DLL"])
def test_compiled_extension_in_a_package_is_refused(tmp_path, planted):
    folder = _package(tmp_path / "pkg", BASE)
    source_fingerprint(folder)
    _package(folder, {planted: b"\x7fELF"})
    with pytest.raises(DependencyPinError, match="compiled extension"):
        source_fingerprint(folder)


def test_symlink_inside_a_package_is_refused(tmp_path):
    folder = _package(tmp_path / "pkg", BASE)
    outside = tmp_path / "outside.py"
    outside.write_text("x = 99\n")
    (folder / "linked.py").symlink_to(outside)
    with pytest.raises(DependencyPinError, match="symbolic link"):
        source_fingerprint(folder)


def test_bytecode_caches_are_ignored_not_refused(tmp_path):
    """Documented residual gap: every normal install has caches, so they cannot be refused."""
    folder = _package(tmp_path / "pkg", BASE)
    before = source_fingerprint(folder)
    _package(folder, {"__pycache__/core.cpython-311.pyc": b"planted", "sub/__pycache__/more.cpython-311.pyc": b"x"})
    assert source_fingerprint(folder) == before


def test_locating_a_package_runs_none_of_its_code(tmp_path, monkeypatch):
    import sys
    marker = tmp_path / "ran.txt"
    site = tmp_path / "site"
    for name in ("pinlazy_a", "pinlazy_b"):
        _package(site / name, {
            "__init__.py": f"open({str(marker)!r}, 'a').write({name!r})\n".encode(),
            "mod.py": b"x = 1\n"})
    monkeypatch.syspath_prepend(str(site))
    probe = Pin("lazy", "d" * 40, ("pinlazy_a", "pinlazy_b"), 0, "")
    folders = project_folders(probe)
    assert set(folders) == {"pinlazy_a", "pinlazy_b"}
    count, digest = project_fingerprint(probe)
    with pytest.raises(DependencyPinError):
        check_pin(probe)                                         # wrong fingerprint: refused...
    check_pin(Pin("lazy", "d" * 40, probe.packages, count, digest))
    assert not marker.exists()                                   # ...and the package code never ran
    assert "pinlazy_a" not in sys.modules and "pinlazy_b" not in sys.modules


@pytest.mark.parametrize("kind", ["missing", "single-file module", "namespace"])
def test_things_that_are_not_regular_packages_are_refused(tmp_path, monkeypatch, kind):
    import sys
    name = "pinodd_" + kind.split()[0].replace("-", "_")
    if kind == "single-file module":
        (tmp_path / f"{name}.py").write_text("x = 1\n")
    elif kind == "namespace":
        (tmp_path / name).mkdir()
        (tmp_path / name / "mod.py").write_text("x = 1\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(DependencyPinError):
        pinned_deps.package_dir(name)
    assert name not in sys.modules


def test_tampered_dependency_runs_no_code_before_the_service_refuses(tmp_path, reviewed_private_packages):
    """A real start, in a fresh process, against a copy of ai4-constrain whose
    `src/__init__.py` has been given a side effect. The start must fail and the
    side effect must not have happened."""
    import subprocess
    import sys

    real = {pin.project: project_folders(pin) for pin in PINS}
    site = tmp_path / "site"
    for folders in real.values():
        for name, folder in folders.items():
            shutil.copytree(folder, site / name, ignore=shutil.ignore_patterns("__pycache__"))
    marker = tmp_path / "dependency-code-ran.txt"
    init = site / "src" / "__init__.py"
    init.write_bytes(init.read_bytes() + f"\nopen({str(marker)!r}, 'w').write('ran')\n".encode())

    state = tmp_path / "state"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AI4_AUTHORITY_")}
    env.update({
        "PYTHONPATH": os.pathsep.join([str(site), str(ROOT / "src"), str(ROOT / "packages" / "ai4-receipts" / "src")]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "AI4_AUTHORITY_API_KEY": "test-pilot-api-key-" + "X" * 40,
        "AI4_AUTHORITY_DB": str(state / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(state / "meter"),
        "AI4_AUTHORITY_SIGNING_KEY_FILE": str(state / "sign.key"),
        "AI4_AUTHORITY_METER_KEY_FILE": str(state / "meter.key"),
    })
    code = "from gate_demo.authority_server import create_from_environment as go; go()"
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode != 0
    assert "DependencyPinError" in result.stderr and "ai4-constrain is not the reviewed version" in result.stderr
    assert not marker.exists()
    assert not state.exists()

    # Control: the same process setup with the untampered copy starts, and only then does the code run.
    init.write_bytes(init.read_bytes().replace(f"\nopen({str(marker)!r}, 'w').write('ran')\n".encode(), b""))
    ok = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert ok.returncode == 0, ok.stderr[-400:]
    assert state.exists()
