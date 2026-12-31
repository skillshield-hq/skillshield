"""Lock skills, a saved MCP tool listing or an MCP client config, and report what changed."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
from bisect import bisect_left
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from skillshield import __version__
from skillshield.archives import is_archive, is_office_text, office_text, read_archive_file
from skillshield.capabilities import script_capabilities
from skillshield.ci import _is_scanned, highest_level
from skillshield.frontmatter import declared_tools, parse_frontmatter
from skillshield.ignore import _FINGERPRINT_RE, IgnoreFile, finding_fingerprint
from skillshield.mcp import parse_listing
from skillshield.mcp_config import parse_config
from skillshield.models import SkillScanResult
from skillshield.rules import RULE_RUG_PULL, _remote_instructions_spans
from skillshield.scanner import (
    COMPILED_PYTHON_EXTENSIONS,
    SkillScanner,
    _dir_is_skipped,
    _is_text_member,
    _member_encoding,
    _prepare_views,
    _read_text,
    decode_text,
)

LOCK_VERSION = 1
SKILL_FILE = "SKILL.md"

_CHUNK_SIZE = 1 << 20


class LockError(Exception):
    """A skill could not be locked."""


def _raise(error: OSError) -> None:
    raise error


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_skill_file(directory: Path) -> bool:
    # A listing, not a lookup, so SKILL.md is matched case-sensitively on every OS.
    return SKILL_FILE in os.listdir(directory)


# An Agent Plugins manifest names its schema, and so the version it targets.
_PLUGIN_FILE = "plugin.json"
_PLUGIN_SCHEMA_PREFIX = "https://agent-plugins.org/schemas/"


def _is_plugin(directory: Path, manifest_hashes: dict[Path, str] | None) -> bool:
    """Whether a directory is an Agent Plugins plugin: a plugin.json whose $schema is the spec's.

    A plugin carries skills, an mcp.json and client folders such as com.example.client/,
    so it is locked as one unit, and a change to any of them is reported.
    """
    try:
        if _PLUGIN_FILE not in os.listdir(directory):
            return False
        manifest = directory / _PLUGIN_FILE
        raw = manifest.read_bytes()
        if manifest_hashes is not None:
            # Rescan can reuse this read rather than opening an unchanged manifest twice.
            manifest_hashes[manifest] = f"sha256:{hashlib.sha256(raw).hexdigest()}"
        data = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return False
    schema = data.get("$schema") if isinstance(data, dict) else None
    return isinstance(schema, str) and schema.startswith(_PLUGIN_SCHEMA_PREFIX)


def _is_unit(directory: Path, manifest_hashes: dict[Path, str] | None) -> bool:
    return _has_skill_file(directory) or _is_plugin(directory, manifest_hashes)


def find_skills(target: Path, *, manifest_hashes: dict[Path, str] | None = None) -> list[Path]:
    """Directories under target that hold a SKILL.md, or that are Agent Plugins plugins.

    A SKILL.md inside a skill is part of that skill, not a skill of its own, and the skills
    inside a plugin are part of the plugin. A symbolic link to a skill or plugin directory
    counts as that unit; other linked directories are not followed.
    """
    if _is_unit(target, manifest_hashes):
        return [target]
    skills = []
    for root, dirs, files in os.walk(target, onerror=_raise):
        current = Path(root)
        if current != target and (
            SKILL_FILE in files or (_PLUGIN_FILE in files and _is_plugin(current, manifest_hashes))
        ):
            skills.append(current)
            dirs.clear()
            continue
        kept = []
        for d in dirs:
            path = current / d
            if path.is_symlink():
                if _is_unit(path, manifest_hashes):
                    skills.append(path)
            elif not _dir_is_skipped(path):
                kept.append(d)
        dirs[:] = kept
    return sorted(skills)


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(_CHUNK_SIZE):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


# The frontmatter fields lock records, as the skill declares them to the agent.
_DECLARED_TEXT_FIELDS = ("name", "description")
_DECLARED_TOOLS_FIELD = "allowed-tools"


def read_declared(skill: Path) -> dict | None:
    """The name, description and allowed tools a skill's SKILL.md declares.

    An agent loads the name and description of every installed skill, and the allowed
    tools are what it may run without asking, so a change to any of them matters more
    than an edited sentence. Returns None when the directory has no SKILL.md of its
    own, and an empty dict when it has one with no frontmatter, or none of these fields.
    Raises OSError when the SKILL.md is there but cannot be read.
    """
    path = skill / SKILL_FILE
    try:
        # stat, not lstat: a linked SKILL.md is read as scan reads it, but a FIFO is not.
        if not _has_skill_file(skill) or not stat.S_ISREG(path.stat().st_mode):
            return None
    except OSError:
        return None
    # A SKILL.md that is there but cannot be read fails, as hashing it would: an entry
    # written without "declared" would be compared as a legacy lock from then on.
    text = path.read_bytes().decode("utf-8", errors="replace")
    frontmatter = parse_frontmatter(text)
    if frontmatter is None:
        return {}
    declared: dict = {}
    for key in _DECLARED_TEXT_FIELDS:
        value = frontmatter.fields.get(key)
        if isinstance(value, str):
            declared[key] = value
    if _DECLARED_TOOLS_FIELD in frontmatter.fields:
        declared[_DECLARED_TOOLS_FIELD] = declared_tools(frontmatter.fields[_DECLARED_TOOLS_FIELD])
    return declared


def _scan_files(
    skill: Path,
    scanner: SkillScanner,
    exclude: tuple[int, int] | None,
    *,
    previous: dict[str, str] | None = None,
    manifest_hashes: dict[Path, str] | None = None,
) -> tuple[dict[str, str], dict[str, SkillScanResult]]:
    """Hash every file, scanning only additions and edits when given previous hashes.

    Files in skipped directories are left out, except compiled Python, which the
    scanner reads wherever it sits. Symbolic links are recorded by where they
    point, and linked directories are not walked. exclude is the (device, inode)
    of the lock file, left out when it sits inside the skill.
    """
    files: dict[str, str] = {}
    results = {}
    skipped = {skill: False}
    for root, dirs, names in os.walk(skill, onerror=_raise):
        current = Path(root)
        in_skipped = skipped[current]
        for d in list(dirs):
            path = current / d
            if path.is_symlink():
                dirs.remove(d)
                names.append(d)
            else:
                skipped[path] = in_skipped or _dir_is_skipped(path)
        for name in names:
            path = current / name
            if in_skipped and path.suffix.lower() not in COMPILED_PYTHON_EXTENSIONS:
                continue
            info = path.lstat()
            if (info.st_dev, info.st_ino) == exclude:
                continue
            key = path.relative_to(skill).as_posix()
            if stat.S_ISLNK(info.st_mode):
                files[key] = f"symlink:{os.readlink(path).replace(os.sep, '/')}"
            elif stat.S_ISREG(info.st_mode):
                cached = manifest_hashes.get(path) if manifest_hashes is not None else None
                files[key] = cached or _hash_file(path)
            else:
                raise LockError(f"{path} is not a regular file, a directory or a symbolic link")
            if previous is not None and files[key] == previous.get(key):
                continue
            if stat.S_ISLNK(info.st_mode) and not path.is_file():
                continue
            if _is_scanned(path, skill):
                results[key] = scanner.scan_file(path)
    unreadable = [str(skill / key) for key, r in results.items() if r.risk_level == "ERROR"]
    if unreadable:
        raise LockError(f"could not scan {', '.join(unreadable)}")
    return files, results


def _is_runtime_fetch(snippet: str) -> bool:
    # Read the way the scanner read it, so a fetch spelled with hidden or lookalike
    # characters is recognised in the snippet that shows it as written.
    return any(_remote_instructions_spans(view.text) for view in _prepare_views(snippet))


def _spans_in_text(text: str) -> list[tuple[str, int]]:
    """Each fetch in a text, as the scanner reads it, with the line where it starts."""
    found = []
    # Two views of one text can both show the same fetch, which is still one fetch.
    seen: set[tuple[str, int]] = set()
    for view in _prepare_views(text):
        spans = _remote_instructions_spans(view.text)
        if not spans:
            continue
        # Found once, so a text with many fetches is not counted through for each.
        newlines = [m.start() for m in re.finditer("\n", view.text)]
        for start, end in spans:
            entry = (view.text[start:end], bisect_left(newlines, start) + 1)
            if entry not in seen:
                seen.add(entry)
                found.append(entry)
    return found


def _fetches_in_archive(path: Path) -> list[str]:
    """The fetches in the members of an archive that the scanner reads, naming each member."""
    try:
        contents = read_archive_file(path)
    except OSError:
        return []
    snippets = []
    for member in contents.members:
        inner = PurePosixPath(member.name)
        office = is_office_text(member)
        if inner.suffix.lower() in COMPILED_PYTHON_EXTENSIONS or not (
            office or _is_text_member(inner, member.data)
        ):
            continue
        text = decode_text(member.data, _member_encoding(member.data))
        if office:
            text = office_text(member.name, text)
        snippets += [f"{path.name}!{member.path}: {s}" for s, _ in _spans_in_text(text)]
    return snippets


def _fetches_in_text(path: Path) -> tuple[list[str], set[int]]:
    """The fetches written in a file, and for a text file the lines where they start.

    A member of an archive has no line in the archive, and compiled Python has no text.
    """
    if path.suffix.lower() in COMPILED_PYTHON_EXTENSIONS:
        return [], set()
    if is_archive(path.name):
        return _fetches_in_archive(path), set()
    try:
        found = _spans_in_text(_read_text(path))
    except (OSError, ValueError):
        return [], set()
    return [snippet for snippet, _ in found], {line for _, line in found}


def _runtime_fetches(skill: Path, results: dict[str, SkillScanResult]) -> list[dict]:
    """Where a skill tells the agent to fetch instructions at run time and follow them.

    These are the SG-006 matches for instructions read from a URL (#52), not its other
    matches, such as a download piped into a shell. What such a skill does depends on a
    page that is not one of its files, so hashing its files cannot show that it changed.
    """
    fetches = []
    for key, result in sorted(results.items()):
        for finding in result.findings:
            if finding.rule_id != RULE_RUG_PULL.id:
                continue
            # A finding with many matches shows only the first of them, and its lines
            # cover its other matches too, so the file is read again for both. The
            # snippets still tell of a fetch the file does not show as written: one
            # that was decoded.
            shown = [s for s in finding.snippets if _is_runtime_fetch(s)]
            written, lines = _fetches_in_text(skill / key)
            if not (shown or written):
                continue
            if not written and len(shown) == len(finding.snippets) and not is_archive(key):
                # Only decoded fetches, and nothing else matched: the finding's lines are theirs.
                lines = set(finding.line_numbers)
            fetches.append(
                {
                    "file": key,
                    "line_numbers": sorted(lines)[:5],
                    "snippets": (shown or written)[:3],
                }
            )
    return fetches


def lock_skill(
    skill: Path,
    scanner: SkillScanner,
    exclude: tuple[int, int] | None = None,
    *,
    allow_incomplete_domains: bool = False,
    incomplete: list[str] | None = None,
    fetches: list[dict] | None = None,
) -> dict:
    """Record hashes, risk and finding fingerprints relative to one skill.

    The risk level comes from scanning the recorded files, and the files they link to,
    as scan does. What a scan limit left out is added to incomplete. A skill that
    fetches its instructions at run time is still recorded, but marked "lockable": false,
    and the places that fetch are added to fetches.
    """
    from skillshield.scanner import _LISTING_URL_DECODE_WARNING

    files, results = _scan_files(skill, scanner, exclude)
    incomplete_domains = [
        str(skill / key)
        for key, r in results.items()
        if not r.scan_complete and _LISTING_URL_DECODE_WARNING in r.scan_warning
    ]
    if incomplete_domains and not allow_incomplete_domains:
        raise LockError(
            f"incomplete domain inventory for {', '.join(incomplete_domains)}: "
            f"{_LISTING_URL_DECODE_WARNING}"
        )
    if incomplete is not None:
        incomplete += [
            f"{skill / key}: {r.scan_warning}" for key, r in results.items() if r.scan_warning
        ]
    root = str(skill.resolve(strict=False))
    domains = sorted(
        {
            domain
            for key, result in results.items()
            if result.domains and _is_within(str((skill / key).resolve(strict=False)), root)
            for domain in result.domains
        }
    )
    fingerprints = sorted(
        {
            finding_fingerprint(finding, key)
            for key, result in results.items()
            for finding in result.findings
        }
    )
    entry: dict = {
        "files": dict(sorted(files.items())),
        "risk_level": highest_level(list(results.values())),
    }
    if fingerprints:
        entry["findings"] = fingerprints
    if domains:
        entry["domains"] = domains
    declared = read_declared(skill)
    if declared is not None:
        entry["declared"] = declared
    found = _runtime_fetches(skill, results)
    if found:
        entry["lockable"] = False
        if fetches is not None:
            fetches += found
    return entry


def _lock_identity(lock_file: Path) -> tuple[int, int] | None:
    try:
        # lstat, because os.replace replaces a link at that path, not the file it points to.
        info = lock_file.lstat()
        # st_ino is only unique when it is non-zero, so 0 cannot identify the file.
        return (info.st_dev, info.st_ino) if info.st_ino else None
    except FileNotFoundError:
        return None


def _skill_key(skill: Path, lock_file: Path) -> str:
    lock_dir = Path(os.path.abspath(lock_file)).parent
    try:
        return Path(os.path.relpath(os.path.abspath(skill), lock_dir)).as_posix()
    except ValueError as exc:  # Windows: the skill and the lock file are on different drives
        raise LockError(f"{skill} and {lock_file} must be on the same drive") from exc


def build_lock(
    skills: list[Path],
    lock_file: Path,
    folders: frozenset[Path] = frozenset(),
    *,
    allow_incomplete_domains: bool = False,
    incomplete: list[str] | None = None,
    unlockable: list[dict] | None = None,
) -> dict:
    """The lock for the given skills, with paths relative to the lock file.

    A path in folders was locked with --folder: it is one unit whether or not it
    holds a SKILL.md, and its entry says so, so verify treats it the same way.
    Each skill marked "lockable": false is added to unlockable, with the places
    where it fetches its instructions.
    """
    scanner = SkillScanner()
    exclude = _lock_identity(lock_file)
    entries = {}
    for skill in skills:
        key = _skill_key(skill, lock_file)
        fetches: list[dict] = []
        entries[key] = lock_skill(
            skill,
            scanner,
            exclude,
            allow_incomplete_domains=allow_incomplete_domains,
            incomplete=incomplete,
            fetches=fetches,
        )
        if skill in folders:
            entries[key]["folder"] = True
        if fetches and unlockable is not None:
            unlockable.append({"skill": key, "fetches": fetches})
    return {
        "lock_version": LOCK_VERSION,
        "skillshield_version": __version__,
        "locked_at": _now(),
        "skills": entries,
    }


def _is_declared(declared: object) -> bool:
    return (
        isinstance(declared, dict)
        and all(isinstance(declared.get(key, ""), str) for key in _DECLARED_TEXT_FIELDS)
        and isinstance(declared.get(_DECLARED_TOOLS_FIELD, []), list)
        and all(isinstance(tool, str) for tool in declared.get(_DECLARED_TOOLS_FIELD, []))
    )


def _fingerprint(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def build_tool_lock(target: Path) -> dict:
    """Fingerprint the fields an agent reads, keeping no description or schema text."""
    if not stat.S_ISREG(target.stat().st_mode):
        raise LockError(f"{target} is not a regular file")
    try:
        listing = parse_listing(target.read_text(encoding="utf-8"), target.suffix, target.name)
        if listing is None or not listing.has_tools:
            raise LockError(f"{target} is not an MCP tool listing")
        tools = {}
        for tool in listing.tools:
            if not tool.name.strip() or tool.name in tools:
                raise LockError(f"{target} has an empty or duplicate tool name: {tool.name!r}")
            if "description" in tool.raw and tool.description is None:
                raise LockError(f"{target}: invalid description for {tool.name!r}")
            if "inputSchema" in tool.raw and tool.input_schema is None:
                raise LockError(f"{target}: invalid inputSchema for {tool.name!r}")
            description = _fingerprint(tool.description)
            schema = _fingerprint(tool.input_schema)
            tools[tool.name] = {
                "fingerprint": _fingerprint([tool.name, description, schema]),
                "description": description,
                "inputSchema": schema,
            }
    except (ValueError, RecursionError) as exc:
        raise LockError(f"could not read tool listing {target}: {exc}") from exc
    return {
        "lock_version": LOCK_VERSION,
        "skillshield_version": __version__,
        "locked_at": _now(),
        "tools": tools,
    }


def _is_tool_entry(name: str, entry: object) -> bool:
    if not name.strip() or not isinstance(entry, dict):
        return False
    for part in ("description", "inputSchema"):
        digest = entry.get(part)
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            return False
    return entry.get("fingerprint") == _fingerprint(
        [name, entry["description"], entry["inputSchema"]]
    )


def _compare_tools(old: dict, new: dict) -> dict:
    changes = {}
    for name in sorted(old.keys() | new.keys()):
        if name not in old:
            changes[name] = {"change": "added", "severity": "HIGH"}
        elif name not in new:
            changes[name] = {"change": "removed", "severity": "MEDIUM"}
        elif old[name]["fingerprint"] != new[name]["fingerprint"]:
            parts = [k for k in ("description", "inputSchema") if old[name][k] != new[name][k]]
            changes[name] = {
                "change": "changed",
                "parts": parts,
                "severity": "HIGH" if "description" in parts else "MEDIUM",
            }
    return {"changed": bool(changes), "tools": changes}


# The parts of a server entry kept only as fingerprints, because any of them can hold a secret.
_SERVER_HASHES = ("command", "args", "url", "settings")
_SERVER_NAMES = ("env", "headers", "packages")
# A change to one of these runs or contacts something that was not reviewed.
_SERVER_HIGH = frozenset({"command", "args", "url"})


def build_server_lock(target: Path) -> dict:
    """Record what each server in an MCP client config runs or connects to.

    Commands, arguments, URLs and other settings are kept as fingerprints. Environment
    variables and headers are kept by name only, so a new value is not a change.
    """
    if not stat.S_ISREG(target.stat().st_mode):
        raise LockError(f"{target} is not a regular file")
    try:
        config = parse_config(target.read_text(encoding="utf-8"))
        if config is None:
            raise LockError(f"{target} is not an MCP client config")
        servers = {}
        for name, server in config.items():
            entry: dict = {part: _fingerprint(getattr(server, part)) for part in _SERVER_HASHES}
            entry.update({part: getattr(server, part) for part in _SERVER_NAMES})
            servers[name] = {"fingerprint": _fingerprint([name, entry]), **entry}
    except (ValueError, RecursionError) as exc:
        raise LockError(f"could not read MCP client config {target}: {exc}") from exc
    return {
        "lock_version": LOCK_VERSION,
        "skillshield_version": __version__,
        "locked_at": _now(),
        "servers": servers,
    }


def _is_server_entry(name: str, entry: object) -> bool:
    if not name.strip() or not isinstance(entry, dict):
        return False
    rest = {key: value for key, value in entry.items() if key != "fingerprint"}
    return (
        rest.keys() == {*_SERVER_HASHES, *_SERVER_NAMES}
        and all(isinstance(rest[part], str) for part in _SERVER_HASHES)
        and all(
            isinstance(rest[part], list) and all(isinstance(item, str) for item in rest[part])
            for part in _SERVER_NAMES
        )
        and entry.get("fingerprint") == _fingerprint([name, rest])
    )


def _compare_servers(old: dict, new: dict) -> dict:
    changes: dict[str, dict] = {}
    for name in sorted(old.keys() | new.keys()):
        if name not in old:
            changes[name] = {"change": "added", "severity": "HIGH"}
        elif name not in new:
            changes[name] = {"change": "removed", "severity": "MEDIUM"}
        elif old[name]["fingerprint"] != new[name]["fingerprint"]:
            before, after = old[name], new[name]
            compared = (*_SERVER_HASHES, "env", "headers")
            parts = [part for part in compared if before[part] != after[part]]
            changes[name] = {
                "change": "changed",
                "parts": parts,
                "severity": "HIGH" if _SERVER_HIGH.intersection(parts) else "MEDIUM",
            }
            for part in _SERVER_NAMES:
                if before[part] != after[part]:
                    changes[name][part] = {"locked": before[part], "current": after[part]}
    return {"changed": bool(changes), "servers": changes}


def _is_skill_entry(entry: object) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("files"), dict)
        and all(isinstance(value, str) for value in entry["files"].values())
        and not any("\0" in name for name in entry["files"])
        and isinstance(entry.get("risk_level"), str)
        and isinstance(entry.get("findings", []), list)
        and all(
            isinstance(fp, str) and _FINGERPRINT_RE.fullmatch(fp)
            for fp in entry.get("findings", [])
        )
        # type() and not isinstance(), because JSON 1 is not a folder mark.
        and type(entry.get("folder", False)) is bool
        and type(entry.get("lockable", True)) is bool
        and (
            "domains" not in entry
            or (
                isinstance(entry["domains"], list)
                and all(isinstance(domain, str) for domain in entry["domains"])
            )
        )
        and ("declared" not in entry or _is_declared(entry["declared"]))
    )


def read_lock(lock_file: Path) -> dict:
    """Read and check a lock file written by write_lock."""
    try:
        # Checked first, so a FIFO is refused instead of blocking the read.
        if not stat.S_ISREG(lock_file.stat().st_mode):
            raise LockError(f"{lock_file} is not a regular file")
        data = json.loads(lock_file.read_bytes())
    except FileNotFoundError as exc:
        raise LockError(f"{lock_file} not found; run skillshield lock first") from exc
    except OSError as exc:
        raise LockError(f"could not read {lock_file}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise LockError(f"{lock_file} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise LockError(f"{lock_file} is not a skillshield lock file")
    version = data.get("lock_version")
    # type() and not ==, because JSON true and 1.0 both compare equal to 1.
    if type(version) is not int or version != LOCK_VERSION:
        raise LockError(
            f"{lock_file} has lock_version {version!r}; this skillshield reads {LOCK_VERSION}"
        )
    if not isinstance(data.get("skillshield_version", ""), str):
        raise LockError(f"{lock_file} is not a skillshield lock file")
    if "tools" in data:
        tools = data["tools"]
        if (
            "skills" in data
            or not isinstance(tools, dict)
            or not all(_is_tool_entry(name, entry) for name, entry in tools.items())
        ):
            raise LockError(f"{lock_file} is not a skillshield tool lock file")
        return data
    if "servers" in data:
        servers = data["servers"]
        if (
            "skills" in data
            or not isinstance(servers, dict)
            or not all(_is_server_entry(name, entry) for name, entry in servers.items())
        ):
            raise LockError(f"{lock_file} is not a skillshield server lock file")
        return data
    skills = data.get("skills")
    if (
        not isinstance(skills, dict)
        or not all(map(_is_skill_entry, skills.values()))
        or any("\0" in key for key in skills)
    ):
        raise LockError(f"{lock_file} is not a skillshield lock file")
    return data


def diff_lock_domains(previous: dict | None, current: dict) -> dict[str, dict[str, list[str]]]:
    """Return per-skill added and removed external domains relative to ``previous``."""
    if not isinstance(previous, dict):
        return {}
    prev_skills = previous.get("skills")
    curr_skills = current.get("skills")
    if not isinstance(prev_skills, dict) or not isinstance(curr_skills, dict):
        return {}
    changes: dict[str, dict[str, list[str]]] = {}
    for skill_key in sorted(set(prev_skills) | set(curr_skills)):
        prev_entry = (
            prev_skills.get(skill_key) if isinstance(prev_skills.get(skill_key), dict) else {}
        )
        curr_entry = (
            curr_skills.get(skill_key) if isinstance(curr_skills.get(skill_key), dict) else {}
        )
        raw_old = prev_entry.get("domains")
        raw_new = curr_entry.get("domains")
        old_domains = (
            {d for d in raw_old if isinstance(d, str)} if isinstance(raw_old, list) else set()
        )
        new_domains = (
            {d for d in raw_new if isinstance(d, str)} if isinstance(raw_new, list) else set()
        )
        added = sorted(new_domains - old_domains)
        removed = sorted(old_domains - new_domains)
        if added or removed:
            changes[skill_key] = {"added": added, "removed": removed}
    return changes


def write_lock(lock: dict, lock_file: Path) -> None:
    """Write the lock as sorted JSON, replacing any old file in one step.

    When nothing but the time would change, the previous locked_at is kept, so
    locking the same skills again gives a byte-identical file.
    """
    try:
        previous = read_lock(lock_file)
    except LockError:
        previous = None
    if previous is not None and "locked_at" in previous:
        if {**previous, "locked_at": lock["locked_at"]} == lock:
            lock = {**lock, "locked_at": previous["locked_at"]}
    data = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode("utf-8")
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = lock_file.with_name(f".{lock_file.name}.{secrets.token_hex(8)}.tmp")
    # O_EXCL refuses a file or link planted at that name. mkstemp does too, but it
    # creates the file 0600, and the lock should get the usual umask mode.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        os.replace(tmp, lock_file)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _compare_declared(locked: dict, current: dict) -> dict:
    """What changed in the name, description and allowed tools a skill declares.

    A lock written before SkillShield recorded them has no "declared" entry, and is
    not compared, so upgrading does not report every skill's tools as added.
    """
    if "declared" not in locked:
        return {}
    old, new = locked["declared"], current.get("declared") or {}
    changes: dict = {}
    old_tools = old.get(_DECLARED_TOOLS_FIELD, [])
    new_tools = new.get(_DECLARED_TOOLS_FIELD, [])
    added = sorted(set(new_tools) - set(old_tools))
    removed = sorted(set(old_tools) - set(new_tools))
    if added:
        # A skill that can now run more without asking stands out in the summary.
        changes["tools_added"] = added
        changes["severity"] = "HIGH"
    if removed:
        changes["tools_removed"] = removed
    for key in _DECLARED_TEXT_FIELDS:
        if old.get(key) != new.get(key):
            changes[key] = {"locked": old.get(key), "current": new.get(key)}
    return changes


def _compare_skill(locked: dict, current: dict) -> dict | None:
    old, new = locked["files"], current["files"]
    changes = {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "changed": sorted(name for name in old.keys() & new.keys() if old[name] != new[name]),
        "risk_level": {"locked": locked["risk_level"], "current": current["risk_level"]},
    }
    declared = _compare_declared(locked, current)
    if declared:
        changes["declared"] = declared
    unchanged = locked["risk_level"] == current["risk_level"]
    if (
        unchanged
        and not declared
        and not (changes["added"] or changes["removed"] or changes["changed"])
    ):
        return None
    return changes


def compare_locks(locked: dict, current: dict) -> dict:
    """What changed from the locked skills to the current ones."""
    old, new = locked["skills"], current["skills"]
    skills = {}
    for key in sorted(old.keys() & new.keys()):
        changes = _compare_skill(old[key], new[key])
        if changes is not None:
            skills[key] = changes
    new_skills = sorted(new.keys() - old.keys())
    missing_skills = sorted(old.keys() - new.keys())
    return {
        "changed": bool(skills or new_skills or missing_skills),
        "missing_skills": missing_skills,
        "new_skills": new_skills,
        "skills": skills,
    }


def _is_within(path: str, directory: str) -> bool:
    path, directory = os.path.normcase(path), os.path.normcase(directory)
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:  # Windows: different drives
        return False


def _identity(path: str) -> tuple[int, int] | None:
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return (info.st_dev, info.st_ino) if info.st_ino else None


def _ancestors(path: str):
    while True:
        yield path
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent


def _lock_spelling(root: str, locked_paths: list[str]) -> str:
    """root spelled the way the lock spells the same directory.

    A target reached another way, in another case or through a symbolic link,
    is then compared path by path, the same way lock wrote it. Directories are
    matched by (device, inode) and not by realpath, because two locked skills can
    be one directory under two names, and each keeps its own name.
    """
    # Keep this fast path case-sensitive. A different spelling on Windows must
    # reach the identity lookup below, or rescan treats every file as new.
    if any(
        path == root
        or path.startswith(root.rstrip(os.sep) + os.sep)
        or root.startswith(path.rstrip(os.sep) + os.sep)
        for path in locked_paths
    ):
        return root
    spellings: dict[tuple[int, int], str] = {}
    for path in sorted(locked_paths):
        for ancestor in _ancestors(path):
            identity = _identity(ancestor)
            if identity is None:
                continue
            # Two locked skills can be one directory; prefer the one that is not a link.
            known = spellings.get(identity)
            if known is None or (os.path.islink(known) and not os.path.islink(ancestor)):
                spellings[identity] = ancestor
    for ancestor in _ancestors(root):
        spelled = spellings.get(_identity(ancestor))
        if spelled is not None:
            return os.path.normpath(os.path.join(spelled, os.path.relpath(root, ancestor)))
    return root


def _new_findings(
    skills: list[Path],
    lock_file: Path,
    locked: dict,
    ignore: IgnoreFile | None,
    manifest_hashes: dict[Path, str],
    unlockable: list[dict],
) -> list[dict]:
    """Compare fingerprints within each skill, using the ignore file's own base for acceptance.

    Only added and changed files are scanned, except in a skill the lock marks
    "lockable": false: that one is read in full, so unlockable says where it fetches
    now, and leaves it out once it no longer does. Any other skill is added to
    unlockable when a file scanned now fetches.
    """
    scanner = SkillScanner()
    exclude = _lock_identity(lock_file)
    findings = []
    for skill in skills:
        key = _skill_key(skill, lock_file)
        previous = locked.get(key, {})
        known = set(previous.get("findings", []))
        _, results = _scan_files(
            skill,
            scanner,
            exclude,
            previous=previous.get("files", {}),
            manifest_hashes=manifest_hashes,
        )
        # Before the ignore file is applied: accepting the finding does not make the
        # skill's instructions any more fixed.
        fetched_in = results
        if previous.get("lockable") is False:
            _, fetched_in = _scan_files(skill, scanner, exclude, manifest_hashes=manifest_hashes)
        fetches = _runtime_fetches(skill, fetched_in)
        if fetches:
            unlockable.append({"skill": key, "fetches": fetches})
        for path, result in sorted(results.items()):
            if ignore is not None:
                try:
                    ignore.apply(result, skill / path)
                except ValueError as exc:  # Windows: no relative path across drives.
                    raise LockError(f"cannot apply {ignore.path} to {skill / path}: {exc}") from exc
            for finding in result.findings:
                fingerprint = finding_fingerprint(finding, path)
                if fingerprint not in known:
                    findings.append(
                        {
                            "skill": key,
                            "file": path,
                            "id": finding.rule_id,
                            "name": finding.name,
                            "severity": finding.severity.value,
                            "fingerprint": fingerprint,
                            "snippets": finding.snippets[:3],
                            "line_numbers": finding.line_numbers[:5],
                        }
                    )
    return findings


def verify(
    target: Path, lock_file: Path, *, rescan: bool = False, ignore: IgnoreFile | None = None
) -> dict:
    """Compare a saved MCP listing, an MCP client config or the skills under target with
    lock_file, or return just the new findings in the skills in rescan mode.

    Only locked skills under target are compared, so verifying one skill of a
    locked folder does not report the others as missing. For skills, the report also
    lists the ones that fetch their instructions at run time, under "unlockable".
    """
    locked = read_lock(lock_file)
    if "tools" in locked:
        if rescan:
            raise LockError(f"{lock_file} locks a tool listing; --rescan reads locked skills")
        return _compare_tools(locked["tools"], build_tool_lock(target)["tools"])
    if "servers" in locked:
        if rescan:
            raise LockError(f"{lock_file} locks MCP servers; --rescan reads locked skills")
        return _compare_servers(locked["servers"], build_server_lock(target)["servers"])
    lock_dir = os.path.dirname(os.path.abspath(lock_file))
    paths = {key: os.path.abspath(os.path.join(lock_dir, key)) for key in locked["skills"]}
    root = os.path.abspath(target)
    # abspath drops ".." as text, and the OS resolves it after following links.
    if _identity(root) != _identity(str(target)):
        raise LockError(f"{target} leads somewhere else once its links are followed")
    root = _lock_spelling(root, list(paths.values()))
    for key, path in paths.items():
        if _is_within(root, path) and os.path.normcase(root) != os.path.normcase(path):
            raise LockError(f"{target} is inside the locked skill {key}; verify {key} instead")
    in_target = {
        key: entry for key, entry in locked["skills"].items() if _is_within(paths[key], root)
    }
    manifest_hashes: dict[Path, str] = {}
    skills = []
    if os.path.isdir(root):
        skills = find_skills(Path(root), manifest_hashes=manifest_hashes if rescan else None)
    # A folder locked with --folder is one unit: it is hashed again as a whole, and
    # a SKILL.md inside it is part of it, not a new skill.
    folders = [
        Path(paths[key])
        for key, entry in in_target.items()
        if entry.get("folder") and os.path.isdir(paths[key])
    ]
    skills = [s for s in skills if not any(_is_within(str(s), str(f)) for f in folders)]
    skills = sorted(set(skills) | set(folders))
    if not skills and not in_target:
        if not target.exists():
            raise LockError(f"{target} not found")
        raise LockError(f"no skills found in {target}, and {lock_file} has none under it")
    unlockable: list[dict] = []
    if rescan:
        report = {
            "new_findings": _new_findings(
                skills, lock_file, in_target, ignore, manifest_hashes, unlockable
            )
        }
    else:
        current = build_lock(
            skills,
            lock_file,
            frozenset(folders),
            allow_incomplete_domains=True,
            unlockable=unlockable,
        )
        report = compare_locks({"skills": in_target}, current)
    # Listed in every report, changed or not, so a skill no lock can cover is not forgotten.
    report["unlockable"] = unlockable
    report["skillshield_version"] = {
        "current": __version__,
        "locked": locked.get("skillshield_version"),
    }
    return report


_STAGED_AGENT_NAMES = frozenset(
    {
        "skill.md",
        "claude.md",
        "agents.md",
        "gemini.md",
        "memory.md",
        "copilot-instructions.md",
        ".cursorrules",
        ".windsurfrules",
        ".roorules",
        ".rules",
    }
)
_STAGED_AGENT_DIRS = frozenset(
    {
        "skills",
        "memory",
        ".claude",
        ".cursor",
        ".clinerules",
        ".roo",
        ".agents",
        ".codex",
        ".gemini",
    }
)
_HIGH_STAGED_CAPABILITIES = frozenset({"network", "secrets", "environment", "persistence"})


def _is_staged_agent_file(rel_posix: str) -> bool:
    """Whether a repository-relative POSIX path is a skill, rule or memory file."""
    parts = PurePosixPath(rel_posix).parts
    if not parts:
        return False
    if parts[-1].lower() in _STAGED_AGENT_NAMES:
        return True
    if any(part.lower() in _STAGED_AGENT_DIRS for part in parts[:-1]):
        return True
    lowered = tuple(part.lower() for part in parts[:-1])
    return len(lowered) >= 2 and lowered[0] == ".github" and lowered[1] == "instructions"


def _git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise LockError(f"could not run git: {exc}") from exc


def _git_repo_root(start: Path) -> Path:
    cwd = start if start.is_dir() else start.parent
    proc = _git(cwd, "rev-parse", "--show-toplevel")
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise LockError(f"{start} is not inside a git repository: {detail}")
    return Path(proc.stdout.decode("utf-8", errors="replace").strip())


def _git_staged_paths(repo_root: Path) -> list[str]:
    proc = _git(repo_root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise LockError(f"could not list staged files: {detail}")
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [entry for entry in raw.split("\0") if entry]


def _git_blob(repo_root: Path, spec: str) -> bytes | None:
    proc = _git(repo_root, "show", spec)
    if proc.returncode != 0:
        return None
    return proc.stdout


def _match_locked_skill(
    abs_path: str, locked_paths: dict[str, str]
) -> tuple[str | None, str | None]:
    """Return ``(skill_key, rel_posix)`` for the deepest locked skill containing ``abs_path``."""
    best_key: str | None = None
    best_len = -1
    for key, skill_dir in locked_paths.items():
        if _is_within(abs_path, skill_dir) and len(skill_dir) > best_len:
            best_key = key
            best_len = len(skill_dir)
    if best_key is None:
        return None, None
    rel = Path(os.path.relpath(abs_path, locked_paths[best_key])).as_posix()
    return best_key, rel


def _extract_capabilities(data: bytes, filename: str) -> set[str]:
    text = decode_text(data)
    return {cap.name for cap in script_capabilities(text, filename)}


def verify_staged(
    target: Path | None, lock_file: Path, *, ignore: IgnoreFile | None = None
) -> dict:
    """Compare git-staged changes to skills, CLAUDE.md, AGENTS.md and memory files
    against ``lock_file``, reporting new findings and new script capabilities.

    Only staged blobs from the git index are scanned, so unstaged working-tree edits
    are ignored. When a commit touches no agent or locked files, returns an empty report.
    """
    base = Path(".") if target is None else target
    if not base.exists():
        raise LockError(f"{base} not found")
    repo_root = _git_repo_root(base)
    scope_abs = os.path.abspath(base)

    locked: dict | None = None
    locked_paths: dict[str, str] = {}
    if lock_file.exists():
        locked = read_lock(lock_file)
        if "tools" in locked or "servers" in locked:
            raise LockError(f"{lock_file} does not lock skills; --staged reads locked skills")
        lock_dir = os.path.dirname(os.path.abspath(lock_file))
        locked_paths = {
            key: os.path.abspath(os.path.join(lock_dir, key)) for key in locked["skills"]
        }

    staged_all = _git_staged_paths(repo_root)
    candidates: list[tuple[str, str, str | None, str | None]] = []
    for rel_posix in sorted(staged_all):
        abs_path = os.path.abspath(repo_root / Path(*PurePosixPath(rel_posix).parts))
        if target is not None and not _is_within(abs_path, scope_abs):
            continue
        skill_key, rel_in_skill = _match_locked_skill(abs_path, locked_paths)
        if skill_key is not None or _is_staged_agent_file(rel_posix):
            candidates.append((rel_posix, abs_path, skill_key, rel_in_skill))

    if not candidates:
        return {
            "new_capabilities": [],
            "new_findings": [],
            "staged_files": [],
            "skillshield_version": {
                "current": __version__,
                "locked": locked.get("skillshield_version") if locked else None,
            },
            "unlockable": [],
        }

    if locked is None:
        # Raises LockError with the standard "not found; run skillshield lock first" message.
        locked = read_lock(lock_file)

    scanner = SkillScanner()
    new_findings: list[dict] = []
    new_capabilities: list[dict] = []
    unlockable: list[dict] = []
    staged_files: list[str] = []

    with tempfile.TemporaryDirectory(prefix="skillshield-staged-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for rel_posix, abs_path, skill_key, rel_in_skill in candidates:
            blob = _git_blob(repo_root, f":{rel_posix}")
            if blob is None:
                continue
            staged_files.append(rel_posix)
            staged_hash = f"sha256:{hashlib.sha256(blob).hexdigest()}"
            previous = locked["skills"].get(skill_key, {}) if skill_key is not None else {}
            if (
                rel_in_skill is not None
                and previous.get("files", {}).get(rel_in_skill) == staged_hash
            ):
                continue

            parts = PurePosixPath(rel_posix).parts
            tmp_file = tmp_root.joinpath(*parts)
            tmp_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file.write_bytes(blob)

            display_skill = (
                skill_key
                if skill_key is not None
                else (PurePosixPath(rel_posix).parent.as_posix() or ".")
            )
            display_file = (
                rel_in_skill if rel_in_skill is not None else PurePosixPath(rel_posix).name
            )

            result = scanner.scan_file(tmp_file)
            if result.risk_level == "ERROR":
                raise LockError(f"could not scan staged {rel_posix}")

            fetches = _runtime_fetches(tmp_file.parent, {tmp_file.name: result})
            if fetches:
                for fetch in fetches:
                    fetch["file"] = display_file
                unlockable.append({"skill": display_skill, "fetches": fetches})

            if ignore is not None:
                try:
                    ignore.apply(result, Path(abs_path))
                except ValueError as exc:
                    raise LockError(f"cannot apply {ignore.path} to {abs_path}: {exc}") from exc

            known_fps = set(previous.get("findings", []))
            for finding in result.findings:
                fp = finding_fingerprint(finding, display_file)
                if fp not in known_fps:
                    new_findings.append(
                        {
                            "skill": display_skill,
                            "file": display_file,
                            "id": finding.rule_id,
                            "name": finding.name,
                            "severity": finding.severity.value,
                            "fingerprint": fp,
                            "snippets": finding.snippets[:3],
                            "line_numbers": finding.line_numbers[:5],
                        }
                    )

            staged_caps = _extract_capabilities(blob, tmp_file.name)
            if staged_caps:
                if "capabilities" in previous:
                    known_caps = set(previous["capabilities"])
                else:
                    head_blob = _git_blob(repo_root, f"HEAD:{rel_posix}")
                    known_caps = (
                        _extract_capabilities(head_blob, tmp_file.name)
                        if head_blob is not None
                        else set()
                    )
                added_caps = sorted(staged_caps - known_caps)
                if added_caps:
                    severity = (
                        "HIGH" if _HIGH_STAGED_CAPABILITIES.intersection(added_caps) else "MEDIUM"
                    )
                    new_capabilities.append(
                        {
                            "skill": display_skill,
                            "file": display_file,
                            "added": added_caps,
                            "severity": severity,
                        }
                    )

    return {
        "new_capabilities": new_capabilities,
        "new_findings": new_findings,
        "staged_files": staged_files,
        "skillshield_version": {
            "current": __version__,
            "locked": locked.get("skillshield_version"),
        },
        "unlockable": unlockable,
    }
