"""Agent identity claims: who the operator says an agent is.

The referee is neutral about who names an agent. An operator may bind one
optional *identity claim* to each agent. The claim is signed into every
assessment issued to that agent. Nothing here verifies an identity at request
time, and nothing here ever fetches, resolves or interprets an id: a claim is
inert, strictly validated text.

Schemes (a closed list):

- ``ai4-name``: a second-level ``.ai4`` name, following the AI4 Proof Binding
  spec v0.1 §5 (which calls this ``issuer.type: uns-name``). Stored and
  signed in normalized form. Optional evidence is the spec's verified proof
  manifest digest, taken from a resolver profile.
- ``external:<namespace>``: an identifier from any other system. Carried and
  signed; never checked.

A record therefore shows what the operator asserted. It is not a certificate
of identity.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

SCHEME_AI4_NAME = "ai4-name"
MAX_ID_CHARS = 128
PROFILE_SCHEMA = "ai4.agent-profile.v0"

# AI4 Proof Binding spec v0.1 §5.1, applied with fullmatch, with one further
# refusal for new claims: a label with "--" in its third and fourth places.
# That is the reserved shape of encoded international names (xn--...), and
# .ai4 names have none. The independent verifier still accepts the older,
# looser shape, so earlier records keep verifying.
_AI4_NAME = re.compile(r"(?![a-z0-9-]{2}--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")
_EXTERNAL_SCHEME = re.compile(r"external:[a-z][a-z0-9-]{0,31}")
_EXTERNAL_ID = re.compile(r"[!-~]{1,128}")          # printable ASCII, no spaces
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CLAIM_KEYS = frozenset({"scheme", "id", "evidence_sha256"})
_TRIMMED = " \t\n\r\x0b\x0c"                    # space, tab, LF, CR, VT, FF and nothing else


class IdentityError(ValueError):
    """The identity claim, name or profile is not acceptable."""


def normalize_ai4_name(text: Any) -> str:
    """Trim, lowercase and check a second-level ``.ai4`` name (spec §5).

    A name that does not match is an input error. Two guards keep this never
    looser than the spec or than ai4-resolver's ``normalizeAi4Name``:

    - the whole input must be plain ASCII *before* anything is removed,
      because lowercasing some non-ASCII characters yields ASCII letters and
      Python's default ``strip`` removes some non-ASCII whitespace;
    - only the six ordinary ASCII whitespace characters are trimmed. Python's
      default ``strip`` would also remove U+001C to U+001F, which the
      resolver does not treat as whitespace.
    """
    if not isinstance(text, str):
        raise IdentityError("a .ai4 name must be text")
    if not text.isascii():
        raise IdentityError("a .ai4 name must be plain ASCII")
    name = text.strip(_TRIMMED).lower()
    if not _AI4_NAME.fullmatch(name):
        if len(name) > 4 and name[2:4] == "--":
            raise IdentityError(
                "a .ai4 name may not have '--' in its third and fourth places "
                "(the xn-- shape of encoded international names)")
        raise IdentityError("not a second-level .ai4 name")
    return name


@dataclass(frozen=True)
class IdentityClaim:
    scheme: str
    id: str
    evidence_sha256: str | None = None

    def to_mapping(self) -> dict[str, str]:
        """Exactly what is stored and signed. Evidence is omitted when absent."""
        out = {"scheme": self.scheme, "id": self.id}
        if self.evidence_sha256 is not None:
            out["evidence_sha256"] = self.evidence_sha256
        return out


def make_claim(scheme: Any, id: Any, evidence_sha256: Any = None) -> IdentityClaim:
    """Validate and normalize a claim. The stored id is the normalized one."""
    if not isinstance(scheme, str):
        raise IdentityError("identity scheme must be text")
    if scheme == SCHEME_AI4_NAME:
        clean = normalize_ai4_name(id)
    elif _EXTERNAL_SCHEME.fullmatch(scheme):
        if not isinstance(id, str) or not _EXTERNAL_ID.fullmatch(id):
            raise IdentityError(
                f"an external id must be 1 to {MAX_ID_CHARS} printable ASCII characters with no spaces")
        clean = id
    else:
        raise IdentityError("identity scheme must be ai4-name or external:<namespace>")
    if evidence_sha256 is not None and (
            not isinstance(evidence_sha256, str) or not _SHA256.fullmatch(evidence_sha256)):
        raise IdentityError("evidence_sha256 must be 64 lowercase hex characters")
    return IdentityClaim(scheme, clean, evidence_sha256)


def parse_claim(data: Any) -> IdentityClaim:
    """Read a stored claim. It must already be in normalized form."""
    if not isinstance(data, dict) or not {"scheme", "id"} <= set(data) <= _CLAIM_KEYS:
        raise IdentityError("an identity claim needs scheme and id (evidence_sha256 optional), nothing else")
    claim = make_claim(data["scheme"], data["id"], data.get("evidence_sha256"))
    if "evidence_sha256" in data and data["evidence_sha256"] is None:
        raise IdentityError("omit evidence_sha256 instead of setting it to null")
    if claim.id != data["id"]:
        raise IdentityError("a stored .ai4 name must already be normalized")
    return claim


def claim_from_profile(profile: Any, name: Any) -> IdentityClaim:
    """An ``ai4-name`` claim whose evidence is the proof digest a profile reports as verified.

    This reads fields of a file the operator supplies. The file is not signed
    and nothing here confirms it came from ai4-resolver or re-checks the
    proof: it is a guard against using a profile that itself says it is
    unverified, simulated or about another name, not a verification.

    Accepted only when all of these hold; otherwise refused:
    the profile is an ``ai4.agent-profile.v0``; it is not simulated; its name
    equals the normalized name; its proof manifest status is ``verified``
    (``declared`` is not verified); and the computed and declared digests are
    equal. The evidence is the computed digest of the manifest bytes.
    """
    clean = normalize_ai4_name(name)
    if not isinstance(profile, dict) or profile.get("schema_version") != PROFILE_SCHEMA:
        raise IdentityError(f"not an {PROFILE_SCHEMA} profile")
    if "simulation" not in profile or profile["simulation"] is not None:
        raise IdentityError("a simulated profile is not evidence")
    try:
        profile_name = normalize_ai4_name(profile.get("name"))
    except IdentityError:
        raise IdentityError("the profile's name is not a second-level .ai4 name") from None
    if profile_name != clean:
        raise IdentityError("the profile is for a different name")
    trust = profile.get("trust")
    manifest = trust.get("proof_manifest") if isinstance(trust, dict) else None
    if not isinstance(manifest, dict):
        raise IdentityError("the profile has no proof manifest section")
    if manifest.get("status") != "verified":
        raise IdentityError("the profile's proof manifest is not verified")
    computed, declared = manifest.get("computed_sha256"), manifest.get("declared_sha256")
    if not isinstance(computed, str) or not _SHA256.fullmatch(computed) or computed != declared:
        raise IdentityError("the profile's computed and declared proof digests do not agree")
    subject = manifest.get("subject_name")
    if subject is not None and subject != clean:
        raise IdentityError("the proof manifest is about a different name")
    return IdentityClaim(SCHEME_AI4_NAME, clean, computed)
