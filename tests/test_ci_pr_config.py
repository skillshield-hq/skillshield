"""Tests for pull request agent config file reporting in skillshield.ci (#434)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from skillshield.ci import run


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def _init_pr_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "SKILL.md").write_text("# Safe skill\n", encoding="utf-8")
    (repo / ".vscode").mkdir()
    (repo / ".vscode" / "settings.json").write_text('{"editor.tabSize": 2}\n', encoding="utf-8")
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text('{"theme": "dark"}\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    _git(repo, "checkout", "-b", "feature")
    return repo


def test_pr_reports_added_and_changed_config_files_but_ignores_untouched(tmp_path):
    repo = _init_pr_repo(tmp_path)
    # Added config file
    (repo / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    # Changed config file
    (repo / ".vscode" / "settings.json").write_text('{"editor.tabSize": 4}\n', encoding="utf-8")
    # .claude/settings.json remains untouched
    _git(repo, "add", ".mcp.json", ".vscode/settings.json")
    _git(repo, "commit", "-m", "add and edit config files")

    summary = tmp_path / "summary.md"
    sarif = tmp_path / "out.sarif"
    env = {
        "SKILLSHIELD_PATHS": "SKILL.md",
        "SKILLSHIELD_WORKSPACE": str(repo),
        "SKILLSHIELD_SARIF_FILE": str(sarif),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
    }

    # Default fail-on (high) reports config changes without failing.
    assert run(env) == 0

    summary_text = summary.read_text(encoding="utf-8")
    assert "Agent config files changed in this pull request" in summary_text
    assert "Added `.mcp.json`" in summary_text
    assert "Changed `.vscode/settings.json`" in summary_text
    assert ".claude/settings.json" not in summary_text

    sarif_data = json.loads(sarif.read_text(encoding="utf-8"))
    notes = [r for r in sarif_data["runs"][0]["results"] if r["ruleId"] == "SG-CONFIG-CHANGE"]
    assert len(notes) == 2
    assert all(n["level"] == "note" for n in notes)
    uris = [n["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for n in notes]
    assert uris == [".mcp.json", ".vscode/settings.json"]


def test_pr_fail_on_any_config_change_exits_1_when_config_modified(tmp_path):
    repo = _init_pr_repo(tmp_path)
    (repo / ".vscode" / "tasks.json").write_text('{"version": "2.0.0"}\n', encoding="utf-8")
    _git(repo, "add", ".vscode/tasks.json")
    _git(repo, "commit", "-m", "add tasks.json")

    summary = tmp_path / "summary.md"
    env = {
        "SKILLSHIELD_PATHS": "SKILL.md",
        "SKILLSHIELD_WORKSPACE": str(repo),
        "SKILLSHIELD_FAIL_ON": "any-config-change",
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
    }

    assert run(env) == 1
    assert "Added `.vscode/tasks.json`" in summary.read_text(encoding="utf-8")


def test_pr_fail_on_any_config_change_exits_0_when_only_untouched_configs_exist(tmp_path):
    repo = _init_pr_repo(tmp_path)
    (repo / "SKILL.md").write_text("# Still safe skill\n", encoding="utf-8")
    _git(repo, "add", "SKILL.md")
    _git(repo, "commit", "-m", "edit skill only")

    summary = tmp_path / "summary.md"
    sarif = tmp_path / "out.sarif"
    env = {
        "SKILLSHIELD_PATHS": "SKILL.md",
        "SKILLSHIELD_WORKSPACE": str(repo),
        "SKILLSHIELD_FAIL_ON": "any-config-change",
        "SKILLSHIELD_SARIF_FILE": str(sarif),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
    }

    assert run(env) == 0
    assert "Agent config files changed" not in summary.read_text(encoding="utf-8")
    sarif_data = json.loads(sarif.read_text(encoding="utf-8"))
    assert all(r["ruleId"] != "SG-CONFIG-CHANGE" for r in sarif_data["runs"][0]["results"])
