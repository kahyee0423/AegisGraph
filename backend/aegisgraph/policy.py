from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from aegisgraph.schema import SecurityGraph

_VALID_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_FORBIDDEN_IGNORE_PATTERNS = {"*", "**", "**/*", ".", "./", "/"}


class AegisPolicy(BaseModel):
    ignore_paths: list[str] = Field(default_factory=list)
    allow_trifecta: list[str] = Field(default_factory=list)
    trusted_domains: list[str] = Field(default_factory=list)
    fail_on: Literal["none", "low", "medium", "high", "critical"] | None = None


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        pass

    # zero-dependency fallback parser for simple `key: value` and `- list_item` YAML
    result: dict[str, Any] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        stripped = line.lstrip()
        if stripped.startswith("- ") and current_key is not None:
            val = stripped[2:].strip().strip("\"'")
            result.setdefault(current_key, []).append(val)
        elif ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip().strip("\"'")
            if val:
                result[key] = val
                current_key = None
            else:
                result[key] = []
                current_key = key
    return result


def load_policy(
    search_root: Path, explicit_path: Path | None = None
) -> tuple[AegisPolicy, Path | None]:
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    else:
        base = search_root if search_root.is_dir() else search_root.parent
        candidates.extend(
            [
                base / ".aegisgraph.yml",
                base / ".aegisgraph.yaml",
                Path.cwd() / ".aegisgraph.yml",
                Path.cwd() / ".aegisgraph.yaml",
            ]
        )

    for cand in candidates:
        if cand.is_file():
            data = _parse_simple_yaml(cand.read_text(encoding="utf-8-sig"))
            return AegisPolicy.model_validate(data), cand

    return AegisPolicy(), None


def path_is_ignored(file_path: Path, root: Path, ignore_paths: list[str]) -> bool:
    if not ignore_paths:
        return False
    try:
        rel = file_path.relative_to(root).as_posix()
    except ValueError:
        rel = file_path.as_posix()

    for pattern in ignore_paths:
        pat = pattern.replace("\\", "/").strip("/")
        if not pat or pat in _FORBIDDEN_IGNORE_PATTERNS:
            continue
        if (
            fnmatch.fnmatch(rel, pat)
            or fnmatch.fnmatch(rel, f"{pat}/*")
            or rel.startswith(f"{pat}/")
            or pat in file_path.parts
        ):
            return True
    return False


# apply trusted_domains & allow_trifecta policy metadata onto a SecurityGraph before auditing
def apply_policy_to_graph(graph: SecurityGraph, policy: AegisPolicy) -> SecurityGraph:
    if not policy.trusted_domains and not policy.allow_trifecta:
        return graph

    updated = graph.model_copy(deep=True)
    # reject wildcards / overly broad substrings like "*", ".", "http", "com"
    trusted = [
        d.lower().strip()
        for d in policy.trusted_domains
        if _VALID_DOMAIN_RE.match(d.lower().strip())
    ]
    allowed_agents = {a.lower().strip() for a in policy.allow_trifecta if a.strip()}

    for node in updated.nodes:
        if allowed_agents and (
            node.id.lower() in allowed_agents or node.label.lower() in allowed_agents
        ):
            node.metadata["allow_trifecta"] = True

        if trusted and node.is_exfiltration_sink:
            blob = f"{node.label} {node.description} {node.metadata}".lower()
            if any(dom in blob for dom in trusted):
                node.scope_constraint = "internal_domain_only"

    return updated
