"""Per-customer configuration for the Authority API: declared tools and a policy.

A customer ("tenant") is described by one JSON file placed on the server by
the operator. It declares the customer's own agent tools and the policy that
judges them. Nothing in the file is code:

- a tool is a name, a list of text arguments, and a *target template* such as
  ``"{remote}/{branch}"`` that says which argument values form the thing the
  policy matches on;
- the policy is the same ordered, default-deny rule list the Gate already
  uses (``gate_demo.policy.Policy``).

The file can only describe. It cannot make the service run anything, read
files or reach the network: templates substitute declared argument names and
nothing else, and declared tools have no ``run`` behaviour at all.

File shape::

    {"version": 1,
     "tenant": "acme",
     "tools": [{"name": "refund_payment",
                "description": "Refund an order.",
                "params": ["order_id", "amount_minor", "currency"],
                "target": "{currency}"}],
     "policy": {"version": 1, "default": "DENY", "rules": [...]}}
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai4_receipts import CanonicalError, canonical_bytes, loads_strict, sha256_hex
from gate_demo.policy import Policy, PolicyError
from gate_demo.tools import ToolError

CONFIG_VERSION = 1
MAX_FILE_BYTES = 262_144
MAX_TOOLS = 64
MAX_PARAMS = 16
MAX_DESCRIPTION = 200
MAX_TARGET_TEMPLATE = 256

_FILE_KEYS = frozenset({"version", "tenant", "tools", "policy"})
_TOOL_KEYS = frozenset({"name", "description", "params", "target"})
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TENANT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
_PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]{0,63})\}")


class TenantConfigError(ValueError):
    """The customer file is malformed. The service must not start on it."""


def _split_template(template: str, params: tuple[str, ...], where: str) -> tuple[tuple[str, str | None], ...]:
    """Parse a target template into (literal, placeholder-or-None) parts.

    Only ``{name}`` for a declared argument is allowed. Any other brace is an
    error, so there is no formatting mini-language to abuse.
    """
    parts: list[tuple[str, str | None]] = []
    cursor = 0
    for match in _PLACEHOLDER.finditer(template):
        literal = template[cursor:match.start()]
        if "{" in literal or "}" in literal:
            raise TenantConfigError(f"{where}: stray brace in target template")
        name = match.group(1)
        if name not in params:
            raise TenantConfigError(f"{where}: target refers to undeclared argument {name!r}")
        parts.append((literal, name))
        cursor = match.end()
    tail = template[cursor:]
    if "{" in tail or "}" in tail:
        raise TenantConfigError(f"{where}: stray brace in target template")
    parts.append((tail, None))
    return tuple(parts)


@dataclass(frozen=True)
class DeclaredTool:
    name: str
    description: str
    params: tuple[str, ...]
    target_template: str
    _parts: tuple[tuple[str, str | None], ...]

    def target(self, args: dict[str, str]) -> str:
        out: list[str] = []
        for literal, name in self._parts:
            out.append(literal)
            if name is not None:
                out.append(args[name])
        return "".join(out)


@dataclass(frozen=True)
class TenantConfig:
    tenant: str
    tools: dict[str, DeclaredTool]
    policy: Policy
    config_sha256: str

    def build_action(self, tool: str, args: Any) -> dict[str, Any]:
        """Validate ``tool`` and ``args`` and return the canonical action object.

        Same contract as ``gate_demo.tools.build_action``: the argument set
        must be exactly the declared one and every value must be text. Nothing
        is executed.
        """
        spec = self.tools.get(tool) if isinstance(tool, str) else None
        if spec is None:
            raise ToolError(f"unknown tool: {tool!r}")
        if not isinstance(args, dict):
            raise ToolError("args must be an object")
        if set(args) != set(spec.params):
            raise ToolError(f"{tool}: args must be exactly {sorted(spec.params)}")
        for name, value in args.items():
            if not isinstance(value, str):
                raise ToolError(f"{tool}: argument {name} must be a string")
        clean = {name: args[name] for name in spec.params}
        return {"tool": tool, "args": clean, "target": spec.target(clean)}


def _parse_tool(item: Any, index: int) -> DeclaredTool:
    where = f"tool {index}"
    if not isinstance(item, dict):
        raise TenantConfigError(f"{where}: must be an object")
    unknown = set(item) - _TOOL_KEYS
    if unknown:
        raise TenantConfigError(f"{where}: unknown keys {sorted(unknown)}")
    name = item.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise TenantConfigError(f"{where}: name must match [a-z][a-z0-9_]* (at most 64 characters)")
    where = f"tool {name!r}"
    description = item.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        raise TenantConfigError(f"{where}: description must be text of at most {MAX_DESCRIPTION} characters")
    params = item.get("params", [])
    if not isinstance(params, list) or len(params) > MAX_PARAMS:
        raise TenantConfigError(f"{where}: params must be a list of at most {MAX_PARAMS} names")
    for param in params:
        if not isinstance(param, str) or not _NAME.fullmatch(param):
            raise TenantConfigError(f"{where}: argument names must match [a-z][a-z0-9_]*")
    if len(set(params)) != len(params):
        raise TenantConfigError(f"{where}: duplicate argument name")
    target = item.get("target")
    if not isinstance(target, str) or not target or len(target) > MAX_TARGET_TEMPLATE:
        raise TenantConfigError(f"{where}: target template is required (at most {MAX_TARGET_TEMPLATE} characters)")
    ordered = tuple(params)
    return DeclaredTool(name, description, ordered, target, _split_template(target, ordered, where))


def parse_tenant_config(data: Any) -> TenantConfig:
    """Validate a parsed customer file and return the configuration."""
    if not isinstance(data, dict):
        raise TenantConfigError("customer file must be a JSON object")
    if set(data) != _FILE_KEYS:
        raise TenantConfigError(f"customer file keys must be exactly {sorted(_FILE_KEYS)}")
    if data["version"] != CONFIG_VERSION or isinstance(data["version"], bool):
        raise TenantConfigError("customer file version must be 1")
    tenant = data["tenant"]
    if not isinstance(tenant, str) or not _TENANT.fullmatch(tenant):
        raise TenantConfigError("tenant must be a simple ASCII identifier (at most 64 characters)")

    raw_tools = data["tools"]
    if not isinstance(raw_tools, list) or not raw_tools or len(raw_tools) > MAX_TOOLS:
        raise TenantConfigError(f"tools must be a non-empty list of at most {MAX_TOOLS}")
    tools: dict[str, DeclaredTool] = {}
    for index, item in enumerate(raw_tools):
        tool = _parse_tool(item, index)
        if tool.name in tools:
            raise TenantConfigError(f"duplicate tool name {tool.name!r}")
        tools[tool.name] = tool

    try:
        policy = Policy.from_mapping(data["policy"])
    except PolicyError as exc:
        raise TenantConfigError(f"policy: {exc}") from exc
    for index, rule in enumerate(policy.rules):
        if rule.tool != "*" and rule.tool not in tools:
            raise TenantConfigError(f"policy rule {index}: tool {rule.tool!r} is not declared")
        if rule.tool != "*":
            extra = set(rule.args) - set(tools[rule.tool].params)
            if extra:
                raise TenantConfigError(
                    f"policy rule {index}: {rule.tool!r} has no argument(s) {sorted(extra)}")
        for value in rule.args.values():
            if not isinstance(value, str):
                raise TenantConfigError(f"policy rule {index}: argument values to match must be text")

    try:
        digest = sha256_hex(canonical_bytes(data))
    except CanonicalError as exc:
        raise TenantConfigError(f"customer file is outside the canonical profile: {exc}") from exc
    return TenantConfig(tenant, tools, policy, digest)


def load_tenant_file(path: str | Path) -> TenantConfig:
    """Read and validate one customer file. Strict JSON: no duplicate keys, no floats."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise TenantConfigError(f"cannot read customer file: {exc.strerror or exc}") from exc
    return parse_tenant_bytes(raw)


def parse_tenant_bytes(raw: bytes) -> TenantConfig:
    """Validate the bytes of a customer file that the caller has already read."""
    if len(raw) > MAX_FILE_BYTES:
        raise TenantConfigError(f"customer file is larger than {MAX_FILE_BYTES} bytes")
    try:
        data = loads_strict(raw)
    except CanonicalError as exc:
        raise TenantConfigError(f"customer file is not strict JSON: {exc}") from exc
    return parse_tenant_config(data)
