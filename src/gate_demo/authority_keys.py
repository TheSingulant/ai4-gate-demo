"""API keys for several agents of one Authority API customer.

The service never stores an API key. The operator keeps a small JSON *key
file* that holds only the SHA-256 of each key and the agent it belongs to::

    {"version": 1,
     "tenant": "acme-example",
     "keys": [{"principal": "support-bot",
               "key_sha256": "<64 hex>",
               "label": "issued 2026-11"}]}

Keys are generated here (43 random URL-safe characters, 256 bits), shown once
and never written anywhere. Because they are long and random, a plain SHA-256
is a sufficient stored form: there is nothing to guess. Do not use this file
format for passwords people choose.

An agent may have more than one key, so a key can be replaced without
downtime: add the new one, switch the agent, remove the old one. A change to
the file takes effect when the service restarts.

Command line (operator only; prints a new key once to the terminal)::

    python -m gate_demo.authority_keys add    --file F --tenant T --principal P [--label L]
    python -m gate_demo.authority_keys list   --file F
    python -m gate_demo.authority_keys remove --file F --key-id ID

Identity claims and name control (see docs/authority-agent-identity.md and
docs/authority-name-control.md)::

    python -m gate_demo.authority_keys identity-set      --file F --principal P --scheme S --id ID
    python -m gate_demo.authority_keys control-statement --file F --principal P --key-id ID --referee-key HEX --out S
    python -m gate_demo.authority_keys control-set       --file F --principal P --manifest M --statement S \
                                                         --record-sha256 H --referee-key HEX
    python -m gate_demo.authority_keys control-clear     --file F --principal P
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from datetime import datetime, timezone

from ai4_receipts import CanonicalError, loads_strict
from gate_demo.agent_identity import (
    SCHEME_AI4_NAME, IdentityClaim, IdentityError, claim_from_profile, make_claim, parse_claim,
)
from gate_demo.name_control import (
    DEFAULT_DAYS, DEFAULT_RECORD, MAX_MANIFEST_BYTES, MAX_STATEMENT_BYTES, ControlBinding, ControlError,
    bound_key, build_statement, make_binding, parse_binding,
)

KEYS_VERSION = 1            # a file with no identity claims
KEYS_VERSION_IDENTITIES = 2  # a file that has an "identities" map
KEYS_VERSION_CONTROLS = 3    # a file that also has a "controls" map
MAX_IDENTITIES = 256
MAX_PROFILE_BYTES = 1_048_576
MAX_FILE_BYTES = 131_072
MAX_KEYS = 256
MAX_LABEL = 80
KEY_ID_CHARS = 12

_FILE_KEYS = frozenset({"version", "tenant", "keys"})
_FILE_KEYS_V2 = _FILE_KEYS | {"identities"}
_FILE_KEYS_V3 = _FILE_KEYS_V2 | {"controls"}
_ENTRY_KEYS = frozenset({"principal", "key_sha256", "label"})
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[ -~]{0,80}")


class KeyFileError(ValueError):
    """The key file is malformed. The service must not start on it."""


@dataclass(frozen=True)
class KeyEntry:
    principal: str
    key_sha256: str
    label: str

    @property
    def key_id(self) -> str:
        """Short public handle for a key (start of its hash). Not a secret."""
        return self.key_sha256[:KEY_ID_CHARS]


@dataclass(frozen=True)
class KeyFile:
    tenant: str
    entries: tuple[KeyEntry, ...]
    # (agent, claim) pairs, sorted by agent. One claim per agent, never per
    # key, so replacing a key cannot change or split an agent's identity.
    identities: tuple[tuple[str, IdentityClaim], ...] = ()
    # (agent, binding) pairs, sorted by agent. At most one per agent, and only
    # for an agent whose claim is an ``ai4-name``. A binding names one key.
    controls: tuple[tuple[str, ControlBinding], ...] = ()

    def control_bindings(self) -> dict[str, dict[str, str]]:
        return {name: binding.to_mapping() for name, binding in self.controls}

    def identity_claims(self) -> dict[str, dict[str, str]]:
        return {name: claim.to_mapping() for name, claim in self.identities}

    def key_hashes(self) -> dict[str, str]:
        return {entry.key_sha256: entry.principal for entry in self.entries}

    def principals(self) -> tuple[str, ...]:
        return tuple(sorted({entry.principal for entry in self.entries}))

    def to_mapping(self) -> dict[str, Any]:
        # The lowest version that can hold the file: 1 with no identity
        # claims, 2 with claims, 3 with name control. A file stays readable by
        # older services until it uses something they do not know.
        version = (KEYS_VERSION_CONTROLS if self.controls
                   else KEYS_VERSION_IDENTITIES if self.identities else KEYS_VERSION)
        out: dict[str, Any] = {
            "version": version,
            "tenant": self.tenant, "keys": [
                {"principal": e.principal, "key_sha256": e.key_sha256, "label": e.label}
                for e in self.entries]}
        if self.identities:
            out["identities"] = self.identity_claims()
        if self.controls:
            out["controls"] = self.control_bindings()
        return out


def hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def new_api_key() -> str:
    """A fresh 256-bit key. The caller shows it once and does not keep it."""
    return secrets.token_urlsafe(32)


def parse_key_file(data: Any, *, allow_empty: bool = False) -> KeyFile:
    if not isinstance(data, dict) or "version" not in data or isinstance(data["version"], bool):
        raise KeyFileError("key file must be an object with a version")
    if data["version"] == KEYS_VERSION:
        if set(data) != _FILE_KEYS:
            raise KeyFileError(f"version 1 key file keys must be exactly {sorted(_FILE_KEYS)}")
    elif data["version"] == KEYS_VERSION_IDENTITIES:
        if set(data) != _FILE_KEYS_V2:
            raise KeyFileError(f"version 2 key file keys must be exactly {sorted(_FILE_KEYS_V2)}")
    elif data["version"] == KEYS_VERSION_CONTROLS:
        if set(data) != _FILE_KEYS_V3:
            raise KeyFileError(f"version 3 key file keys must be exactly {sorted(_FILE_KEYS_V3)}")
    else:
        raise KeyFileError("key file version must be 1, 2 with identities, or 3 with identities and controls")
    tenant = data["tenant"]
    if not isinstance(tenant, str) or not _NAME.fullmatch(tenant):
        raise KeyFileError("tenant must be a simple ASCII identifier")
    raw = data["keys"]
    if not isinstance(raw, list) or len(raw) > MAX_KEYS:
        raise KeyFileError(f"keys must be a list of at most {MAX_KEYS}")
    if not raw and not allow_empty:
        raise KeyFileError("key file holds no keys")
    entries: list[KeyEntry] = []
    seen: set[str] = set()
    ids: set[str] = set()
    for index, item in enumerate(raw):
        where = f"key {index}"
        if not isinstance(item, dict) or not {"principal", "key_sha256"} <= set(item) <= _ENTRY_KEYS:
            raise KeyFileError(f"{where}: needs principal and key_sha256 (label optional), nothing else")
        principal, digest, label = item["principal"], item["key_sha256"], item.get("label", "")
        if not isinstance(principal, str) or not _NAME.fullmatch(principal):
            raise KeyFileError(f"{where}: principal must be a simple ASCII identifier")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise KeyFileError(f"{where}: key_sha256 must be 64 lowercase hex characters")
        if not isinstance(label, str) or not _LABEL.fullmatch(label):
            raise KeyFileError(f"{where}: label must be at most {MAX_LABEL} printable ASCII characters")
        if digest in seen:
            raise KeyFileError(f"{where}: the same key appears twice")
        if digest[:KEY_ID_CHARS] in ids:
            raise KeyFileError(f"{where}: key id collides with another key; issue a new key")
        seen.add(digest)
        ids.add(digest[:KEY_ID_CHARS])
        entries.append(KeyEntry(principal, digest, label))
    identities: list[tuple[str, IdentityClaim]] = []
    if data["version"] in (KEYS_VERSION_IDENTITIES, KEYS_VERSION_CONTROLS):
        raw_claims = data["identities"]
        if not isinstance(raw_claims, dict) or not raw_claims or len(raw_claims) > MAX_IDENTITIES:
            raise KeyFileError(
                f"identities must be a non-empty object of at most {MAX_IDENTITIES} agents "
                "(a file with no claims is version 1)")
        agents = {entry.principal for entry in entries}
        for name in sorted(raw_claims):
            if name not in agents:
                raise KeyFileError(f"identity claim for {name!r}, which has no key")
            try:
                identities.append((name, parse_claim(raw_claims[name])))
            except IdentityError as exc:
                raise KeyFileError(f"identity claim for {name!r}: {exc}") from None
    controls: list[tuple[str, ControlBinding]] = []
    if data["version"] == KEYS_VERSION_CONTROLS:
        raw_controls = data["controls"]
        if not isinstance(raw_controls, dict) or not raw_controls or len(raw_controls) > MAX_IDENTITIES:
            raise KeyFileError(
                f"controls must be a non-empty object of at most {MAX_IDENTITIES} agents "
                "(a file with no controls is version 1 or 2)")
        claims = dict(identities)
        for name in sorted(raw_controls):
            claim = claims.get(name)
            if claim is None or claim.scheme != SCHEME_AI4_NAME:
                raise KeyFileError(f"name control for {name!r}, which has no ai4-name identity claim")
            try:
                binding = parse_binding(raw_controls[name])
                bound_key(binding, name=claim.id, agent=name,
                          key_hashes=[e.key_sha256 for e in entries if e.principal == name])
            except ControlError as exc:
                raise KeyFileError(f"name control for {name!r}: {exc}") from None
            controls.append((name, binding))
        # One bound agent key per name: a name carries one control record, so it
        # cannot stand behind two agents. If an agent has control for a name, no
        # other agent in this file may claim that name at all.
        for name, _binding in controls:
            others = sorted(other for other, claim in identities
                            if other != name and claim.scheme == SCHEME_AI4_NAME and claim.id == claims[name].id)
            if others:
                raise KeyFileError(
                    f"{claims[name].id} has name control for agent {name!r} and is also claimed by "
                    f"{others[0]!r}; a name with control belongs to one agent")
    return KeyFile(tenant, tuple(entries), tuple(identities), tuple(controls))


def load_key_file(path: str | Path, *, allow_empty: bool = False) -> KeyFile:
    """Read and validate a key file. Strict JSON: no duplicate keys, no floats."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise KeyFileError(f"cannot read key file: {exc.strerror or exc}") from exc
    return parse_key_bytes(raw, allow_empty=allow_empty)


def parse_key_bytes(raw: bytes, *, allow_empty: bool = False) -> KeyFile:
    """Validate the bytes of a key file that the caller has already read."""
    if len(raw) > MAX_FILE_BYTES:
        raise KeyFileError(f"key file is larger than {MAX_FILE_BYTES} bytes")
    try:
        data = loads_strict(raw)
    except CanonicalError as exc:
        raise KeyFileError(f"key file is not strict JSON: {exc}") from exc
    return parse_key_file(data, allow_empty=allow_empty)


def _check_destination(path: Path) -> None:
    """The key file must be a plain file in an existing folder, never a link.

    Writing replaces the file by rename. Through a symlink that would quietly
    swap the link for a regular file and leave the real one unchanged.
    """
    if path.is_symlink():
        raise KeyFileError("the key file path is a symbolic link; give the real path")
    if not path.parent.is_dir():
        raise KeyFileError("the folder for the key file does not exist")
    if path.exists() and not path.is_file():
        raise KeyFileError("the key file path is not a regular file")


def save_key_file(path: str | Path, keys: KeyFile) -> None:
    """Write the key file atomically.

    A new file is readable and writable by its owner only. When an existing
    file is replaced, its group and its group-read permission are kept, so an
    operator who made the file readable by the service account's group does
    not lose that on the next change. Write access is never given to anyone
    but the owner, and nothing is ever given to others.
    """
    path = Path(path)
    parse_key_file(keys.to_mapping(), allow_empty=True)  # never write a file we would refuse
    _check_destination(path)
    text = json.dumps(keys.to_mapping(), indent=2, sort_keys=True) + "\n"
    if len(text.encode("ascii")) > MAX_FILE_BYTES:
        # The loader refuses anything larger, so writing it would leave a file
        # that neither this tool nor the service could ever read again.
        raise KeyFileError(
            f"the key file would be larger than {MAX_FILE_BYTES} bytes; "
            "remove unused keys or shorten labels and claims first")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".keys-", suffix=".tmp")
    try:
        mode = 0o600
        try:
            previous = os.stat(path)
        except FileNotFoundError:
            previous = None
        if previous is not None:
            mode |= previous.st_mode & 0o040
            if previous.st_gid != os.fstat(fd).st_gid:
                try:
                    os.fchown(fd, -1, previous.st_gid)
                except OSError:
                    mode = 0o600          # cannot keep the group: fall back to owner only
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def add_key(path: str | Path, *, tenant: str, principal: str, label: str = "") -> tuple[str, KeyEntry]:
    """Issue a key for ``principal``. Returns (the key, its stored entry)."""
    path = Path(path)
    _check_destination(path)
    keys = load_key_file(path, allow_empty=True) if path.exists() else KeyFile(tenant, ())
    if keys.tenant != tenant:
        raise KeyFileError("this key file belongs to a different tenant")
    api_key = new_api_key()
    entry = KeyEntry(principal, hash_key(api_key), label)
    updated = parse_key_file(
        KeyFile(tenant, keys.entries + (entry,), keys.identities, keys.controls).to_mapping())
    save_key_file(path, updated)
    return api_key, entry


def remove_key(path: str | Path, key_id: str) -> KeyEntry:
    """Remove the one key whose id is ``key_id``. Takes effect at restart."""
    _check_destination(Path(path))
    keys = load_key_file(path, allow_empty=True)
    matches = [entry for entry in keys.entries if entry.key_id == key_id]
    if len(matches) != 1:
        raise KeyFileError("no key with that id")
    remaining = tuple(e for e in keys.entries if e is not matches[0])
    agent = matches[0].principal
    if agent in dict(keys.identities) and not any(e.principal == agent for e in remaining):
        raise KeyFileError(
            f"this is the last key of {agent}, which has an identity claim; "
            "clear the claim first (identity-clear) or add another key")
    control = dict(keys.controls).get(agent)
    if control is not None and bound_key(
            control, name=dict(keys.identities)[agent].id, agent=agent,
            key_hashes=[e.key_sha256 for e in keys.entries if e.principal == agent]) == matches[0].key_sha256:
        raise KeyFileError(
            f"this is the key that {agent}'s name control is bound to; "
            "clear the control first (control-clear). A new key needs a new statement and record.")
    save_key_file(path, KeyFile(keys.tenant, remaining, keys.identities, keys.controls))
    return matches[0]


def set_identity(path: str | Path, *, principal: str, scheme: str, id: str,
                 evidence_sha256: str | None = None, profile_path: str | Path | None = None) -> IdentityClaim:
    """Bind one identity claim to an agent that already has a key. Takes effect at restart.

    With ``profile_path`` (``ai4-name`` only) the evidence is read from an
    ``ai4.agent-profile.v0`` file you supply. The tool reads that file's fields.
    It refuses a file that reports itself as unverified, simulated, or about
    another name. It does not verify the file or the proof, and it does not
    contact a resolver. The profile is a public document; never pass the hash
    of a secret as evidence.
    """
    path = Path(path)
    _check_destination(path)
    keys = load_key_file(path, allow_empty=True)
    if principal not in keys.principals():
        raise KeyFileError("that agent has no key in this file; add a key first")
    try:
        if profile_path is not None:
            if scheme != SCHEME_AI4_NAME or evidence_sha256 is not None:
                raise KeyFileError("a profile is evidence for an ai4-name claim only, and replaces --evidence-sha256")
            try:
                with open(profile_path, "rb") as handle:
                    raw = handle.read(MAX_PROFILE_BYTES + 1)     # never read more than the limit
            except OSError as exc:
                raise KeyFileError(f"cannot read profile: {exc.strerror or exc}") from None
            if len(raw) > MAX_PROFILE_BYTES:
                raise KeyFileError(f"profile file is larger than {MAX_PROFILE_BYTES} bytes")
            try:
                profile = loads_strict(raw)                      # duplicate keys are refused, not last-wins
            except CanonicalError as exc:
                raise KeyFileError(f"profile is not strict JSON: {exc}") from None
            claim = claim_from_profile(profile, id)
        else:
            claim = make_claim(scheme, id, evidence_sha256)
    except IdentityError as exc:
        raise KeyFileError(str(exc)) from None
    claims = dict(keys.identities)
    if principal in dict(keys.controls) and (
            claim.scheme != SCHEME_AI4_NAME or claim.id != claims[principal].id):
        raise KeyFileError("this agent has name control for its current name; clear it first (control-clear)")
    claims[principal] = claim
    if len(claims) > MAX_IDENTITIES:
        raise KeyFileError("too many identity claims")
    updated = KeyFile(keys.tenant, keys.entries, tuple(sorted(claims.items())), keys.controls)
    parse_key_file(updated.to_mapping())          # the whole file must still be acceptable
    save_key_file(path, updated)
    return claim


def clear_identity(path: str | Path, *, principal: str) -> IdentityClaim:
    """Remove an agent's identity claim. Later records carry none; earlier ones are unchanged."""
    path = Path(path)
    _check_destination(path)
    keys = load_key_file(path, allow_empty=True)
    claims = dict(keys.identities)
    if principal not in claims:
        raise KeyFileError("that agent has no identity claim")
    if principal in dict(keys.controls):
        raise KeyFileError("this agent has name control; clear it first (control-clear)")
    removed = claims.pop(principal)
    save_key_file(path, KeyFile(keys.tenant, keys.entries, tuple(sorted(claims.items())), keys.controls))
    return removed


def _read_limited(path: str | Path, limit: int, what: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)                         # never read more than the limit
    except OSError as exc:
        raise KeyFileError(f"cannot read {what}: {exc.strerror or exc}") from None
    if len(raw) > limit:
        raise KeyFileError(f"{what} is larger than {limit} bytes")
    return raw


def _ai4_claim(keys: KeyFile, principal: str) -> IdentityClaim:
    claim = dict(keys.identities).get(principal)
    if claim is None or claim.scheme != SCHEME_AI4_NAME:
        raise KeyFileError("that agent has no ai4-name identity claim; set one first (identity-set)")
    return claim


def control_statement(path: str | Path, *, principal: str, key_id: str, referee_key: str,
                      days: int = DEFAULT_DAYS, now: datetime | None = None) -> bytes:
    """The control statement text for one key of an agent. Writes nothing to the key file.

    The name's holder publishes this text, points a control manifest at it and
    sets the record on the name. This tool does none of that.
    """
    keys = load_key_file(path, allow_empty=True)
    claim = _ai4_claim(keys, principal)
    matches = [e for e in keys.entries if e.principal == principal and e.key_id == key_id]
    if len(matches) != 1:
        raise KeyFileError("that agent has no key with that id")
    try:
        return build_statement(name=claim.id, referee_key=referee_key, agent=principal,
                               key_sha256=matches[0].key_sha256,
                               not_before=now or datetime.now(timezone.utc), days=days)
    except ControlError as exc:
        raise KeyFileError(str(exc)) from None


def set_control(path: str | Path, *, principal: str, manifest_path: str | Path, statement_path: str | Path,
                record_sha256: str, referee_key: str, record: str = DEFAULT_RECORD,
                now: datetime | None = None) -> ControlBinding:
    """Bind name control evidence to an agent. Takes effect at restart.

    ``record_sha256`` is the value of ``<record>.sha256`` on the name as YOU
    read it. The tool only checks that the files and that value agree with
    each other, with this key file and with ``referee_key``. It does not read
    a chain and cannot tell whether the record is really on the name.
    """
    path = Path(path)
    _check_destination(path)
    keys = load_key_file(path, allow_empty=True)
    claim = _ai4_claim(keys, principal)
    manifest = _read_limited(manifest_path, MAX_MANIFEST_BYTES, "control manifest")
    statement = _read_limited(statement_path, MAX_STATEMENT_BYTES, "control statement")
    try:
        binding = make_binding(manifest=manifest, statement=statement,
                               record_sha256=record_sha256, record=record)
        bound_key(binding, name=claim.id, agent=principal, referee_key=referee_key,
                  key_hashes=[e.key_sha256 for e in keys.entries if e.principal == principal])
        if not binding.parsed().contains(now or datetime.now(timezone.utc)):
            raise ControlError("the control statement's time window does not include now")
    except ControlError as exc:
        raise KeyFileError(str(exc)) from None
    controls = dict(keys.controls)
    controls[principal] = binding
    updated = KeyFile(keys.tenant, keys.entries, keys.identities, tuple(sorted(controls.items())))
    parse_key_file(updated.to_mapping())          # refuses a name that another agent also claims
    save_key_file(path, updated)
    return binding


def clear_control(path: str | Path, *, principal: str) -> ControlBinding:
    """Remove an agent's name control. Later records carry none; earlier ones are unchanged."""
    path = Path(path)
    _check_destination(path)
    keys = load_key_file(path, allow_empty=True)
    controls = dict(keys.controls)
    if principal not in controls:
        raise KeyFileError("that agent has no name control")
    removed = controls.pop(principal)
    save_key_file(path, KeyFile(keys.tenant, keys.entries, keys.identities, tuple(sorted(controls.items()))))
    return removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m gate_demo.authority_keys")
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="issue a key for an agent; the key is printed once")
    add.add_argument("--file", required=True)
    add.add_argument("--tenant", required=True)
    add.add_argument("--principal", required=True)
    add.add_argument("--label", default="")
    lst = sub.add_parser("list", help="list key ids, agents and labels (never keys)")
    lst.add_argument("--file", required=True)
    rem = sub.add_parser("remove", help="remove one key by id")
    rem.add_argument("--file", required=True)
    rem.add_argument("--key-id", required=True)
    ident = sub.add_parser("identity-set", help="bind an identity claim to an agent (what the operator asserts)")
    ident.add_argument("--file", required=True)
    ident.add_argument("--principal", required=True)
    ident.add_argument("--scheme", required=True, help="ai4-name or external:<namespace>")
    ident.add_argument("--id", required=True)
    ident.add_argument("--evidence-sha256", default=None, help="SHA-256 of a PUBLIC backing document")
    ident.add_argument(
        "--profile", default=None,
        help="ai4.agent-profile.v0 file to read for evidence (ai4-name only). "
             "The tool reads the file; it does not verify it or contact a resolver.",
    )
    clear = sub.add_parser("identity-clear", help="remove an agent's identity claim")
    clear.add_argument("--file", required=True)
    clear.add_argument("--principal", required=True)
    stmt = sub.add_parser("control-statement",
                          help="write the control statement text for one key of an agent (changes nothing)")
    stmt.add_argument("--file", required=True)
    stmt.add_argument("--principal", required=True)
    stmt.add_argument("--key-id", required=True)
    stmt.add_argument("--referee-key", required=True, help="this service's public key hex, from /v1/keys")
    stmt.add_argument("--days", type=int, default=DEFAULT_DAYS)
    stmt.add_argument("--out", required=True, help="file to write; must not exist")
    ctl = sub.add_parser("control-set", help="bind name control evidence to an agent (checks files; reads no chain)")
    ctl.add_argument("--file", required=True)
    ctl.add_argument("--principal", required=True)
    ctl.add_argument("--manifest", required=True, help="the control manifest file")
    ctl.add_argument("--statement", required=True, help="the control statement file")
    ctl.add_argument("--record-sha256", required=True,
                     help="the value of <record>.sha256 on the name, as YOU read it")
    ctl.add_argument("--referee-key", required=True, help="this service's public key hex, from /v1/keys")
    ctl.add_argument("--record", default=DEFAULT_RECORD, help="base record key (default ai4.control)")
    cclear = sub.add_parser("control-clear", help="remove an agent's name control")
    cclear.add_argument("--file", required=True)
    cclear.add_argument("--principal", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "add":
            api_key, entry = add_key(args.file, tenant=args.tenant, principal=args.principal, label=args.label)
            print(f"agent:  {entry.principal}\nkey id: {entry.key_id}\nAPI key (shown once, not stored):\n{api_key}")
        elif args.command == "list":
            keys = load_key_file(args.file, allow_empty=True)
            print(f"tenant: {keys.tenant}")
            for entry in keys.entries:
                print(f"{entry.key_id}  {entry.principal}  {entry.label}")
            for name, claim in keys.identities:
                evidence = f"  evidence {claim.evidence_sha256[:12]}" if claim.evidence_sha256 else "  no evidence"
                print(f"identity  {name}  {claim.scheme}  {claim.id}{evidence}")
            for name, binding in keys.controls:
                parsed = binding.parsed()
                print(f"control   {name}  {binding.record}  manifest {binding.manifest_sha256[:12]}  "
                      f"expires {parsed.expires_at}")
        elif args.command == "identity-set":
            claim = set_identity(args.file, principal=args.principal, scheme=args.scheme, id=args.id,
                                 evidence_sha256=args.evidence_sha256, profile_path=args.profile)
            print(f"agent {args.principal} is now asserted to be {claim.id} under {claim.scheme}"
                  f"{' with evidence ' + claim.evidence_sha256[:12] if claim.evidence_sha256 else ' (no evidence)'}; "
                  "restart the service to apply. This is your assertion; the service does not verify it.")
        elif args.command == "identity-clear":
            claim = clear_identity(args.file, principal=args.principal)
            print(f"cleared the identity claim of agent {args.principal} ({claim.scheme} {claim.id}); "
                  "restart the service to apply")
        elif args.command == "control-statement":
            raw = control_statement(args.file, principal=args.principal, key_id=args.key_id,
                                    referee_key=args.referee_key, days=args.days)
            try:
                with open(args.out, "xb") as handle:
                    handle.write(raw)
            except OSError as exc:
                raise KeyFileError(f"cannot write the statement: {exc.strerror or exc}") from None
            print(f"wrote the control statement to {args.out} "
                  f"(sha256 {hashlib.sha256(raw).hexdigest()}). Nothing else changed. "
                  "The name's holder publishes it, points a control manifest at it and sets the record.")
        elif args.command == "control-set":
            binding = set_control(args.file, principal=args.principal, manifest_path=args.manifest,
                                  statement_path=args.statement, record_sha256=args.record_sha256,
                                  referee_key=args.referee_key, record=args.record)
            print(f"agent {args.principal} now carries name control: record {binding.record}, "
                  f"manifest {binding.manifest_sha256[:12]}, expires {binding.parsed().expires_at}; "
                  "restart the service to apply. The record value was YOUR reading: this tool read no chain "
                  "and cannot tell whether the record is on the name. A new agent key needs a new statement "
                  "and a new record.")
        elif args.command == "control-clear":
            binding = clear_control(args.file, principal=args.principal)
            print(f"cleared the name control of agent {args.principal} ({binding.record}); "
                  "restart the service to apply")
        else:
            entry = remove_key(args.file, args.key_id)
            print(f"removed key {entry.key_id} of agent {entry.principal}; restart the service to apply")
    except KeyFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
