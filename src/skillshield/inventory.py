"""Export a deterministic inventory of installed skills, agent files, and MCP servers.

Supports JSON (``--format json``) and CycloneDX 1.6 JSON (``--format cyclonedx``).
Uses the standard library only and never touches the network.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from skillshield import __version__
from skillshield.ci import highest_level
from skillshield.frontmatter import parse_frontmatter
from skillshield.installed import scan_installed
from skillshield.lock import (
    SKILL_FILE,
    LockError,
    _lock_identity,
    digest_files,
    hash_file,
    hash_skill_files,
)
from skillshield.models import Finding
from skillshield.rules import ALL_RULES
from skillshield.scanner import SkillScanner

INVENTORY_VERSION = 1
CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CYCLONEDX_SPEC_VERSION = "1.6"
TOOL_INFO_URI = "https://github.com/skillshield-hq/skillshield"

# Fixed namespace for deterministic UUIDv5 CycloneDX serialNumber values.
_SERIAL_NAMESPACE = uuid.UUID("7f3d5a92-4c1e-4b8a-9e21-8c6d0a5f3b14")

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_SOURCE_URL_FIELDS = ("source", "source_url", "repository", "homepage", "url")
_VCS_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht")
_SAFE_REF_RE = re.compile(r"[^a-z0-9._-]+")
_TOML_MCP_HEADER_RE = re.compile(
    r'^\s*\[mcp_servers\.(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_-]+))\]\s*(?:#.*)?$'
)
_TOML_ANY_HEADER_RE = re.compile(r"^\s*\[")
_TOML_KV_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*$")
_RULES_BY_ID = {rule.id: rule for rule in ALL_RULES}


@dataclass(frozen=True)
class InventoryFinding:
    """One deduplicated rule finding attached to an inventory item."""

    id: str
    name: str
    severity: str
    description: str
    remediation: str
    tags: tuple[str, ...]
    owasp_tags: tuple[str, ...]
    atlas_tags: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "atlas_tags": list(self.atlas_tags),
            "description": self.description,
            "id": self.id,
            "name": self.name,
            "owasp_tags": list(self.owasp_tags),
            "severity": self.severity,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class InventoryItem:
    """One discovered skill, MCP server, or agent instruction file."""

    kind: str  # "skill", "mcp_server", or "instruction"
    name: str
    agent: str
    path: str
    version: str | None
    source_url: str | None
    sha256: str | None
    highest_risk: str
    rule_ids: tuple[str, ...]
    findings: tuple[InventoryFinding, ...] = field(default_factory=tuple)
    scan_complete: bool = True
    scan_warnings: tuple[str, ...] = field(default_factory=tuple)
    unscanned_members: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "agent": self.agent,
            "findings": [f.to_dict() for f in self.findings],
            "highest_risk": self.highest_risk,
            "kind": self.kind,
            "name": self.name,
            "path": self.path,
            "rule_ids": list(self.rule_ids),
            "scan_complete": self.scan_complete,
            "sha256": self.sha256,
            "source_url": self.source_url,
            "version": self.version,
        }
        if self.scan_warnings:
            out["scan_warnings"] = list(self.scan_warnings)
        if self.unscanned_members:
            out["unscanned_members"] = list(self.unscanned_members)
        return out


def _display_path(path: Path, home: Path, cwd: Path) -> str:
    """Format ``path`` with forward slashes, collapsing ``home`` to ``~``."""
    abs_path = Path(os.path.abspath(path))
    abs_home = Path(os.path.abspath(home))
    abs_cwd = Path(os.path.abspath(cwd))
    try:
        rel_cwd = abs_path.relative_to(abs_cwd)
        # Prefer ~/... when the target sits inside home outside cwd, or relative when under cwd.
        if abs_cwd == abs_home:
            return f"~/{rel_cwd.as_posix()}" if rel_cwd.parts else "~"
        return rel_cwd.as_posix() or "."
    except ValueError:
        pass
    try:
        rel_home = abs_path.relative_to(abs_home)
        return f"~/{rel_home.as_posix()}" if rel_home.parts else "~"
    except ValueError:
        return abs_path.as_posix()


def _sanitize_url(value: object) -> str | None:
    """Keep only clean http(s) URLs with userinfo, query strings and fragments stripped."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    hostname = parts.hostname
    if ":" in hostname:
        hostname = f"[{hostname}]"
    netloc = f"{hostname}:{port}" if port is not None else hostname
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))


def _extract_source_url(mapping: dict[str, Any]) -> str | None:
    for key in _SOURCE_URL_FIELDS:
        val = mapping.get(key)
        if isinstance(val, dict):
            val = val.get("url")
        cleaned = _sanitize_url(val)
        if cleaned:
            return cleaned
    return None


def _extract_version(mapping: dict[str, Any]) -> str | None:
    val = mapping.get("version")
    if isinstance(val, str):
        stripped = val.strip()
        return stripped or None
    return None


def _read_skill_metadata(skill_path: Path) -> tuple[str | None, str | None]:
    """Read declared ``(version, source_url)`` from SKILL.md frontmatter or plugin.json."""
    version: str | None = None
    source_url: str | None = None

    if skill_path.is_dir():
        skill_md = skill_path / SKILL_FILE
        plugin_json = skill_path / "plugin.json"
    else:
        skill_md = skill_path
        plugin_json = None

    if skill_md.is_file():
        try:
            text = skill_md.read_bytes().decode("utf-8", errors="replace")
            fm = parse_frontmatter(text)
            if fm is not None:
                version = _extract_version(fm.fields)
                source_url = _extract_source_url(fm.fields)
        except OSError:
            pass

    if (
        plugin_json is not None
        and plugin_json.is_file()
        and (version is None or source_url is None)
    ):
        try:
            data = json.loads(plugin_json.read_bytes())
            if isinstance(data, dict):
                if version is None:
                    version = _extract_version(data)
                if source_url is None:
                    source_url = _extract_source_url(data)
        except (OSError, ValueError, RecursionError):
            pass

    return version, source_url


def _dedupe_findings(raw_findings: list[Finding]) -> tuple[InventoryFinding, ...]:
    """Collapse findings by rule ID, keeping the highest severity observed per rule."""
    by_rule: dict[str, InventoryFinding] = {}
    for finding in raw_findings:
        sev = finding.severity.value.lower()
        existing = by_rule.get(finding.rule_id)
        if existing is not None and _SEVERITY_RANK.get(sev, -1) <= _SEVERITY_RANK.get(
            existing.severity, -1
        ):
            continue
        tags = tuple(sorted(set(finding.rule.tags)))
        owasp_tags = tuple(t for t in tags if t.startswith("owasp-"))
        atlas_tags = tuple(t for t in tags if t.startswith("atlas-"))
        by_rule[finding.rule_id] = InventoryFinding(
            id=finding.rule_id,
            name=finding.name,
            severity=sev,
            description=finding.rule.description,
            remediation=finding.rule.remediation,
            tags=tags,
            owasp_tags=owasp_tags,
            atlas_tags=atlas_tags,
        )
    return tuple(by_rule[rid] for rid in sorted(by_rule))


def _hash_skill_target(target: Path) -> str | None:
    """Return a 64-char SHA-256 hex digest using ``lock``'s shared hashing helpers."""
    try:
        info = target.stat()
        if stat.S_ISDIR(info.st_mode):
            exclude = _lock_identity(target / "skillshield.lock")
            return digest_files(hash_skill_files(target, exclude=exclude))
        if stat.S_ISREG(info.st_mode):
            return hash_file(target).removeprefix("sha256:")
    except (OSError, LockError):
        return None
    return None


def _collect_installed_items(
    scanner: SkillScanner,
    home: Path,
    cwd: Path,
) -> list[InventoryItem]:
    installed = scan_installed(scanner=scanner, home=home, cwd=cwd)
    grouped: dict[tuple[int, str, str], list[Any]] = {}
    for entry in installed.entries:
        grouped.setdefault(entry.skill_key, []).append(entry)

    items: list[InventoryItem] = []
    for (loc_idx, skill_root_str, skill_name), entries in grouped.items():
        loc = installed.locations[loc_idx]
        results = [e.result for e in entries]
        all_findings = [f for r in results for f in r.findings]
        deduped = _dedupe_findings(all_findings)
        rule_ids = tuple(f.id for f in deduped)
        risk = highest_level(results)
        if any(r.risk_level == "ERROR" for r in results) and risk == "SAFE":
            risk = "ERROR"
        scan_complete = all(r.scan_complete for r in results)
        scan_warnings = tuple(dict.fromkeys(r.scan_warning for r in results if r.scan_warning))
        unscanned_members = tuple(dict.fromkeys(m for r in results for m in r.unscanned_members))

        if loc.is_instructions:
            kind = "instruction"
            target_path = (
                Path(results[0].file_path) if results[0].file_path else Path(skill_root_str)
            )
            version, source_url = None, None
            name = Path(target_path).name
        else:
            kind = "skill"
            candidate = Path(skill_root_str) / skill_name
            if candidate.exists():
                target_path = candidate
            elif results[0].file_path:
                target_path = Path(results[0].file_path)
            else:
                target_path = candidate
            version, source_url = _read_skill_metadata(target_path)
            name = skill_name

        items.append(
            InventoryItem(
                kind=kind,
                name=name,
                agent=loc.agent,
                path=_display_path(target_path, home, cwd),
                version=version,
                source_url=source_url,
                sha256=_hash_skill_target(target_path),
                highest_risk=risk,
                rule_ids=rule_ids,
                findings=deduped,
                scan_complete=scan_complete,
                scan_warnings=scan_warnings,
                unscanned_members=unscanned_members,
            )
        )
    return items


def _strip_toml_comment(value: str) -> str:
    quote = ""
    escaped = False
    for idx, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if quote == '"' and ch == "\\":
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "#":
            return value[:idx].strip()
    return value.strip()


def _parse_toml_simple_value(raw: str) -> Any:
    val = _strip_toml_comment(raw)
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return parsed
        except ValueError:
            pass
        return [_parse_toml_simple_value(part) for part in inner.split(",") if part.strip()]
    return val


def _parse_codex_mcp_toml(text: str) -> dict[str, dict[str, Any]]:
    """Parse ``[mcp_servers.<name>]`` tables from a Codex ``config.toml``."""
    try:
        import tomllib  # Python 3.11+

        data = tomllib.loads(text)
        raw_servers = data.get("mcp_servers")
        if isinstance(raw_servers, dict):
            return {str(name): cfg for name, cfg in raw_servers.items() if isinstance(cfg, dict)}
        return {}
    except ImportError:
        pass
    except Exception as exc:
        print(f"warning: failed to parse Codex MCP config: {exc}", file=sys.stderr)
        return {}

    # Python 3.10 fallback: parse simple [mcp_servers.<name>] tables only.
    servers: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        idx += 1
        header = _TOML_MCP_HEADER_RE.match(line)
        if header:
            name = header.group(1) or header.group(2) or header.group(3)
            current = servers.setdefault(name, {})
            continue
        if _TOML_ANY_HEADER_RE.match(line):
            current = None
            continue
        if current is None:
            continue
        kv = _TOML_KV_RE.match(line)
        if kv:
            raw_val = kv.group(2)
            stripped = _strip_toml_comment(raw_val)
            if stripped.startswith("[") and not stripped.endswith("]"):
                buf = [stripped]
                while idx < len(lines):
                    nxt = _strip_toml_comment(lines[idx])
                    idx += 1
                    if nxt:
                        buf.append(nxt)
                    if nxt.endswith("]"):
                        break
                raw_val = " ".join(buf)
            current[kv.group(1)] = _parse_toml_simple_value(raw_val)
    return servers


def _read_json_mcp_servers(
    path: Path, keys: tuple[str, ...], cwd: Path
) -> dict[str, dict[str, Any]]:
    """Read MCP server mappings from a JSON client config file."""
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict):
        return {}
    servers: dict[str, dict[str, Any]] = {}
    for key in keys:
        section = data.get(key)
        if isinstance(section, dict):
            for name, cfg in section.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    # For ~/.claude.json, include project-scoped mcpServers only for the current cwd.
    if path.name == ".claude.json" and isinstance(data.get("projects"), dict):
        cwd_key = os.path.abspath(cwd)
        project_cfg = data["projects"].get(cwd_key)
        if isinstance(project_cfg, dict) and isinstance(project_cfg.get("mcpServers"), dict):
            for name, cfg in project_cfg["mcpServers"].items():
                if isinstance(cfg, dict):
                    servers.setdefault(str(name), cfg)
    return servers


def _safe_mcp_scan_text(name: str, cfg: dict[str, Any]) -> str:
    """Build scan text from non-secret MCP config fields (never env/header values)."""
    parts = [f"mcp server {name}"]
    cmd_parts: list[str] = []
    cmd = cfg.get("command")
    if isinstance(cmd, str):
        cmd_parts.append(cmd)
    elif isinstance(cmd, list):
        cmd_parts.extend(str(item) for item in cmd if isinstance(item, str))
    args = cfg.get("args")
    if isinstance(args, list):
        cmd_parts.extend(str(item) for item in args if isinstance(item, str))
    if cmd_parts:
        parts.append(" ".join(cmd_parts))
    for field_name in ("url", "description"):
        val = _sanitize_url(cfg.get(field_name)) if field_name == "url" else cfg.get(field_name)
        if isinstance(val, str) and val:
            parts.append(val)
    return "\n".join(parts)


def _hash_mcp_config(cfg: dict[str, Any]) -> str:
    canonical = json.dumps(
        cfg, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mcp_config_candidates(home: Path, cwd: Path) -> list[tuple[str, Path, str]]:
    """Return ``(agent, path, format)`` for known local MCP client config files."""
    candidates = [
        ("Project", cwd / ".mcp.json", "json_mcpServers"),
        ("Claude Code", home / ".claude.json", "json_mcpServers"),
        ("OpenCode", home / ".config" / "opencode" / "opencode.json", "json_mcp"),
        ("Project", cwd / "opencode.json", "json_mcp"),
        ("Codex", home / ".codex" / "config.toml", "toml_codex"),
        ("Codex", cwd / ".codex" / "config.toml", "toml_codex"),
    ]
    seen: set[str] = set()
    unique: list[tuple[str, Path, str]] = []
    for agent, path, fmt in candidates:
        norm = os.path.normcase(os.path.abspath(path))
        if norm in seen:
            continue
        seen.add(norm)
        unique.append((agent, path, fmt))
    return unique


def _collect_mcp_items(
    scanner: SkillScanner,
    home: Path,
    cwd: Path,
) -> list[InventoryItem]:
    items: list[InventoryItem] = []
    for agent, cfg_path, fmt in _mcp_config_candidates(home, cwd):
        try:
            if not cfg_path.is_file():
                continue
            if fmt == "json_mcpServers":
                servers = _read_json_mcp_servers(cfg_path, ("mcpServers",), cwd)
            elif fmt == "json_mcp":
                servers = _read_json_mcp_servers(cfg_path, ("mcp",), cwd)
            else:
                servers = _parse_codex_mcp_toml(
                    cfg_path.read_text(encoding="utf-8", errors="replace")
                )
        except (OSError, ValueError, RecursionError) as exc:
            print(
                f"warning: failed to read MCP config {_display_path(cfg_path, home, cwd)}: {exc}",
                file=sys.stderr,
            )
            continue

        display = _display_path(cfg_path, home, cwd)
        for name in sorted(servers):
            cfg = servers[name]
            scan_text = _safe_mcp_scan_text(name, cfg)
            result = scanner.scan_text(scan_text, name=f"{display}#{name}")
            deduped = _dedupe_findings(result.findings)
            items.append(
                InventoryItem(
                    kind="mcp_server",
                    name=name,
                    agent=agent,
                    path=display,
                    version=_extract_version(cfg),
                    source_url=_extract_source_url(cfg),
                    sha256=_hash_mcp_config(cfg),
                    highest_risk=result.risk_level,
                    rule_ids=tuple(f.id for f in deduped),
                    findings=deduped,
                    scan_complete=result.scan_complete,
                    scan_warnings=(result.scan_warning,) if result.scan_warning else (),
                    unscanned_members=tuple(result.unscanned_members),
                )
            )
    return items


def collect_inventory(
    scanner: SkillScanner | None = None,
    home: Path | None = None,
    cwd: Path | None = None,
) -> list[InventoryItem]:
    """Discover installed skills, agent instruction files, and MCP server configs."""
    active_scanner = scanner or SkillScanner()
    resolved_home = (home or Path.home()).expanduser()
    resolved_cwd = (cwd or Path.cwd()).expanduser()

    items = _collect_installed_items(active_scanner, resolved_home, resolved_cwd)
    items.extend(_collect_mcp_items(active_scanner, resolved_home, resolved_cwd))
    items.sort(key=lambda item: (item.agent, item.kind, item.name, item.path))
    return items


def inventory_to_json(items: list[InventoryItem]) -> dict[str, Any]:
    """Build the deterministic SkillShield inventory JSON document."""
    ordered = sorted(items, key=lambda item: (item.agent, item.kind, item.name, item.path))
    return {
        "inventory_version": INVENTORY_VERSION,
        "items": [item.to_dict() for item in ordered],
        "skillshield_version": __version__,
    }


def _slug(value: str) -> str:
    slug = _SAFE_REF_RE.sub("-", value.lower()).strip("-")
    return slug or "item"


def _bom_ref(item: InventoryItem) -> str:
    identity = f"{item.kind}|{item.agent}|{item.path}|{item.name}"
    short_hash = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    return f"{item.kind}:{_slug(item.agent)}:{_slug(item.name)}:{short_hash}"


def _external_ref_type(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if any(host == vcs or host.endswith(f".{vcs}") for vcs in _VCS_HOSTS):
        return "vcs"
    return "website"


def inventory_to_cyclonedx(items: list[InventoryItem]) -> dict[str, Any]:
    """Build a deterministic CycloneDX 1.6 JSON BOM from inventory items.

    ``metadata.timestamp`` is omitted and ``serialNumber`` is a UUIDv5 derived
    from the canonical component and vulnerability content, so repeated runs on
    unchanged state produce byte-identical output.
    """
    ordered = sorted(items, key=lambda item: (item.agent, item.kind, item.name, item.path))
    components: list[dict[str, Any]] = []
    vuln_groups: dict[tuple[str, str], dict[str, Any]] = {}

    for item in ordered:
        ref = _bom_ref(item)
        comp_type = "data" if item.kind == "instruction" else "application"
        properties = [
            {"name": "skillshield:agent", "value": item.agent},
            {"name": "skillshield:highest_risk", "value": item.highest_risk},
            {"name": "skillshield:kind", "value": item.kind},
            {"name": "skillshield:path", "value": item.path},
        ]
        for rule_id in item.rule_ids:
            properties.append({"name": "skillshield:rule", "value": rule_id})
        if not item.scan_complete:
            properties.append({"name": "skillshield:scan_complete", "value": "false"})
        for warning in item.scan_warnings:
            properties.append({"name": "skillshield:scan_warning", "value": warning})
        for member in item.unscanned_members:
            properties.append({"name": "skillshield:unscanned_member", "value": member})

        component: dict[str, Any] = {
            "bom-ref": ref,
            "name": item.name,
            "properties": properties,
            "type": comp_type,
        }
        if item.version is not None:
            component["version"] = item.version
        if item.sha256 is not None:
            component["hashes"] = [{"alg": "SHA-256", "content": item.sha256}]
        if item.source_url is not None:
            component["externalReferences"] = [
                {"type": _external_ref_type(item.source_url), "url": item.source_url}
            ]
        components.append(component)

        for finding in item.findings:
            key = (finding.id, finding.severity)
            group = vuln_groups.get(key)
            if group is None:
                rule_obj = _RULES_BY_ID.get(finding.id)
                recommendation = (
                    rule_obj.remediation if rule_obj is not None else finding.remediation
                )
                vuln_props: list[dict[str, str]] = []
                for tag in finding.owasp_tags:
                    vuln_props.append({"name": "skillshield:owasp", "value": tag})
                for tag in finding.atlas_tags:
                    vuln_props.append({"name": "skillshield:atlas", "value": tag})
                for tag in finding.tags:
                    if not tag.startswith("owasp-") and not tag.startswith("atlas-"):
                        vuln_props.append({"name": "skillshield:tag", "value": tag})
                group = {
                    "affects": set(),
                    "bom-ref": f"vuln:{finding.id}:{finding.severity}",
                    "description": finding.description,
                    "id": finding.id,
                    "properties": vuln_props,
                    "ratings": [
                        {
                            "severity": finding.severity,
                            "source": {"name": "skillshield"},
                        }
                    ],
                    "recommendation": recommendation,
                    "source": {"name": "skillshield", "url": TOOL_INFO_URI},
                }
                vuln_groups[key] = group
            group["affects"].add(ref)

    vulnerabilities: list[dict[str, Any]] = []
    for key in sorted(vuln_groups):
        group = vuln_groups[key]
        vuln: dict[str, Any] = {
            "affects": [{"ref": ref} for ref in sorted(group["affects"])],
            "bom-ref": group["bom-ref"],
            "description": group["description"],
            "id": group["id"],
            "ratings": group["ratings"],
            "recommendation": group["recommendation"],
            "source": group["source"],
        }
        if group["properties"]:
            vuln["properties"] = group["properties"]
        vulnerabilities.append(vuln)

    digest_input = json.dumps(
        {"components": components, "vulnerabilities": vulnerabilities},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    serial = f"urn:uuid:{uuid.uuid5(_SERIAL_NAMESPACE, digest_input)}"

    return {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "components": components,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "name": "skillshield",
                        "type": "application",
                        "version": __version__,
                    }
                ]
            }
        },
        "serialNumber": serial,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "vulnerabilities": vulnerabilities,
    }


def render_inventory(
    items: list[InventoryItem],
    fmt: str = "json",
) -> str:
    """Serialize inventory items as deterministic UTF-8 JSON with trailing newline."""
    if fmt == "cyclonedx":
        doc = inventory_to_cyclonedx(items)
    elif fmt == "json":
        doc = inventory_to_json(items)
    else:
        raise ValueError(f"unsupported inventory format: {fmt!r}")
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"
