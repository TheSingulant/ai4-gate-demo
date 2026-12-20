"""The exact reviewed versions of the two private packages the referee runs on.

The Authority API was reviewed and deployed against one specific commit of
``ai4-constrain`` (the constraint checker) and one of ``singulant-proof`` (the
usage meter). Until now those commits were written only in install documents.
Both projects have since moved on, so an install that followed their latest
code would run dependency code nobody reviewed for this service.

This module records each reviewed commit together with a fingerprint of the
package's installed files, and checks the fingerprint of whatever Python
actually imported. The service runs the check at startup and refuses to start
on a mismatch. The fingerprint is the same whether the package was installed
from a wheel or put on the path as a source checkout.

To move to a newer dependency version: review it, then change the commit and
fingerprint here in the same pull request, with the reviewer recomputing the
fingerprint independently (``python -m gate_demo.pinned_deps``).
"""

from __future__ import annotations

import hashlib
import importlib.util
from dataclasses import dataclass
from pathlib import Path

# Code and the data files that change behaviour (rule maps, rubrics, prompts).
# Documentation and type markers are not part of the fingerprint.
FINGERPRINT_SUFFIXES = frozenset({".py", ".json", ".yaml", ".yml", ".txt"})

# Both pinned projects are pure Python. A compiled extension inside one of
# their folders was not in the reviewed source and Python would load it in
# preference to nothing else checked here, so its presence is a refusal.
NATIVE_SUFFIXES = frozenset({".so", ".pyd", ".dylib", ".dll"})


class DependencyPinError(RuntimeError):
    """An imported private package is not the reviewed version."""


@dataclass(frozen=True)
class Pin:
    project: str          # repository name under TheSingulant
    commit: str           # the reviewed commit
    packages: tuple[str, ...]   # EVERY top-level package the project installs
    files: int            # number of fingerprinted files at that commit
    sha256: str           # fingerprint of those files


# ai4-constrain installs two top-level packages: ``ai4`` and one literally
# named ``src``, which ``ai4.constrain`` imports from. Both are fingerprinted.
PINS: tuple[Pin, ...] = (
    Pin("ai4-constrain", "0f07169345e0221dae1d3714efef7527436d3d2a", ("ai4", "src"),
        files=135, sha256="23c5925b013b1af975083047ce77dd86946eece3bc9b30034e62c8462b252a2a"),
    Pin("singulant-proof", "bb930a45b42308116915ce5fb4b785e22f2df28c", ("singulant_proof",),
        files=30, sha256="841ac06d73f816c339f4202fa398e7b283d757ac46ab16912abaa0f0590511a4"),
)


def source_fingerprint(package_dir: str | Path) -> tuple[int, str]:
    """(file count, SHA-256) over a package folder's code and data files.

    Each file contributes its path relative to the package folder, its length
    and its bytes, in sorted path order, so renames, additions, removals and
    edits all change the result. A compiled extension anywhere in the folder
    is refused outright.

    Bytecode caches (``__pycache__``) are not fingerprinted and not refused:
    every normal install has them, written by pip or by Python itself. They
    are a residual gap for someone who can already write to the install
    folder; keep that folder owned by root and not writable by the service.
    """
    root = Path(package_dir)
    if not root.is_dir():
        raise DependencyPinError(f"{root} is not a package folder")
    digest = hashlib.sha256()
    count = 0
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if "__pycache__" in path.relative_to(root).parts:
            continue
        if path.suffix.lower() in NATIVE_SUFFIXES or ".so." in path.name.lower():
            raise DependencyPinError(
                f"compiled extension found in a pure-Python package: {path.relative_to(root).as_posix()}")
        if path.is_symlink():
            raise DependencyPinError(
                f"symbolic link found inside a pinned package: {path.relative_to(root).as_posix()}")
        if path.suffix not in FINGERPRINT_SUFFIXES or not path.is_file():
            continue
        data = path.read_bytes()
        name = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(name).to_bytes(4, "big") + name)
        digest.update(len(data).to_bytes(8, "big") + data)
        count += 1
    return count, digest.hexdigest()


def package_dir(package: str) -> Path:
    """Where Python would import ``package`` from, found WITHOUT importing it.

    The folder is located through the import system's own lookup, so none of
    the package's code runs before it has been checked. It must be one regular
    package folder: a namespace package (no ``__init__.py``, possibly several
    folders), a single-file module or a compiled module is refused.
    """
    try:
        spec = importlib.util.find_spec(package)
    except (ImportError, ValueError) as exc:
        raise DependencyPinError(f"{package} cannot be located: {exc}") from None
    if spec is None:
        raise DependencyPinError(f"{package} is not installed")
    locations = list(spec.submodule_search_locations or [])
    origin = spec.origin or ""
    if len(locations) != 1 or Path(origin).name != "__init__.py":
        raise DependencyPinError(f"{package} does not resolve to exactly one regular package folder")
    folder = Path(locations[0]).resolve()
    if Path(origin).resolve().parent != folder:
        raise DependencyPinError(f"{package} does not resolve to exactly one regular package folder")
    return folder


def project_folders(pin: Pin) -> dict[str, Path]:
    """The folder of each of the project's packages, all from one install location.

    Requiring one shared parent stops an unrelated package that merely has
    the same name (``src`` is a common one) from standing in for the real one.
    """
    folders = {name: package_dir(name) for name in pin.packages}
    if len({folder.parent for folder in folders.values()}) != 1:
        raise DependencyPinError(
            f"{pin.project}: its packages are not installed side by side "
            f"({', '.join(sorted(pin.packages))})")
    return folders


def project_fingerprint(pin: Pin, folders: dict[str, str | Path] | None = None) -> tuple[int, str]:
    """(file count, SHA-256) over all of a project's packages together."""
    located = project_folders(pin) if folders is None else {k: Path(v) for k, v in folders.items()}
    if set(located) != set(pin.packages):
        raise DependencyPinError(f"{pin.project}: need a folder for each of {sorted(pin.packages)}")
    digest = hashlib.sha256()
    total = 0
    for name in sorted(pin.packages):
        count, part = source_fingerprint(located[name])
        encoded = name.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big") + encoded)
        digest.update(count.to_bytes(8, "big") + bytes.fromhex(part))
        total += count
    return total, digest.hexdigest()


def check_pin(pin: Pin, folders: dict[str, str | Path] | None = None) -> None:
    """Raise unless the project's packages match the reviewed fingerprint."""
    count, digest = project_fingerprint(pin, folders)
    if (count, digest) != (pin.files, pin.sha256):
        raise DependencyPinError(
            f"{pin.project} is not the reviewed version {pin.commit[:7]}: "
            f"expected {pin.files} files with fingerprint {pin.sha256[:12]}, "
            f"found {count} files with fingerprint {digest[:12]}")


def verify_pinned_dependencies() -> None:
    """Check every pin against what this Python would actually import."""
    for pin in PINS:
        check_pin(pin)


def main() -> int:
    """Print the fingerprint of each importable pinned package and the verdict."""
    status = 0
    for pin in PINS:
        try:
            count, digest = project_fingerprint(pin)
        except Exception as exc:  # report every package, then fail
            print(f"{pin.project}: cannot inspect ({exc})")
            status = 1
            continue
        match = (count, digest) == (pin.files, pin.sha256)
        print(f"{pin.project} @ {pin.commit[:7]}  packages={','.join(pin.packages)}  files={count}  sha256={digest}  "
              f"{'MATCHES the reviewed pin' if match else 'DOES NOT MATCH the reviewed pin'}")
        status |= 0 if match else 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
