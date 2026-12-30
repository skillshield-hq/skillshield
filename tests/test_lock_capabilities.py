"""Tests for script capabilities in JSON, SARIF, skillshield.lock and skillshield verify (#422)."""

from __future__ import annotations

import json
import sys

import pytest

from skillshield import SkillScanner
from skillshield.sarif import report_to_sarif, results_to_sarif


def _run_cli(monkeypatch, *args):
    from skillshield.cli import main

    monkeypatch.setattr(sys, "argv", ["skillshield", *args])
    with pytest.raises(SystemExit) as exit_info:
        main()
    return exit_info.value.code


def _write_skill(skill_dir, files: dict[str, str]):
    for rel, content in files.items():
        path = skill_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _verify(monkeypatch, capsys, *args):
    capsys.readouterr()
    code = _run_cli(monkeypatch, "verify", *args)
    return code, capsys.readouterr().out


@pytest.fixture
def locked_skill(tmp_path, monkeypatch):
    """A locked skill with a clean Python script that has no capabilities yet."""
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "helper"
    _write_skill(
        skill,
        {
            "SKILL.md": "# Helper\n",
            "scripts/run.py": "def run():\n    return 1\n",
        },
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    return skill


def _locked_entry(tmp_path):
    return json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))["skills"][
        "skills/helper"
    ]


def test_json_single_and_directory_output_include_capabilities(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "fetcher"
    _write_skill(
        skill,
        {
            "SKILL.md": "# Fetcher\n",
            "scripts/fetch.py": "import os\nimport requests\nval = os.getenv('APP_LOCALE')\n",
        },
    )

    capsys.readouterr()
    code = _run_cli(monkeypatch, "scan", str(skill / "scripts" / "fetch.py"), "--format", "json")
    assert code == 0
    single = json.loads(capsys.readouterr().out)
    assert single["capabilities"] == ["environment", "network"]

    capsys.readouterr()
    code = _run_cli(monkeypatch, "scan", str(tmp_path / "skills"), "--format", "json")
    assert code == 0
    batch = json.loads(capsys.readouterr().out)
    by_skill = {entry["skill"]: entry for entry in batch["results"]}
    assert by_skill["fetcher/scripts/fetch.py"]["capabilities"] == ["environment", "network"]
    assert "capabilities" not in by_skill["fetcher/SKILL.md"]


def test_sarif_output_includes_capabilities(tmp_path):
    skill = tmp_path / "fetcher"
    _write_skill(
        skill,
        {
            "SKILL.md": "# Fetcher\n",
            "scripts/fetch.py": "import urllib.request\n",
        },
    )
    scanner = SkillScanner()
    single = scanner.scan_file(skill / "scripts" / "fetch.py")
    log = results_to_sarif([single])
    assert log["runs"][0]["properties"]["capabilities"] == {"fetch.py": ["network"]}

    report = scanner.scan_directory(tmp_path)
    batch_log = report_to_sarif(report)
    assert batch_log["runs"][0]["properties"]["capabilities"] == {
        "fetcher/scripts/fetch.py": ["network"]
    }


def test_lock_records_capabilities(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write_skill(
        tmp_path / "skills" / "helper",
        {
            "SKILL.md": "# Helper\n",
            "scripts/run.py": "import os\nimport socket\n_ = os.getenv('TOKEN')\n",
        },
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    assert _locked_entry(tmp_path)["capabilities"] == ["environment", "network"]


def test_lock_records_empty_capabilities_when_none(locked_skill, tmp_path):
    assert _locked_entry(tmp_path)["capabilities"] == []


@pytest.mark.parametrize(
    "capability, code_snippet",
    [
        ("network", "import requests\n"),
        ("secrets", "open('~/.ssh/id_rsa')\n"),
        ("environment", "import os\n_ = os.getenv('SECRET')\n"),
        ("persistence", "open('~/.bashrc', 'a').write('echo hi')\n"),
    ],
)
def test_verify_flags_added_high_risk_capability_at_high(
    locked_skill, monkeypatch, capsys, capability, code_snippet
):
    (locked_skill / "scripts" / "run.py").write_text(code_snippet, encoding="utf-8")

    code, out = _verify(monkeypatch, capsys, "skills")
    assert code == 1
    assert f"  capabilities added    {capability}  (HIGH)\n" in out
    assert "HIGH: 1 skill(s) added high-risk capabilities" in out

    code, out = _verify(monkeypatch, capsys, "skills", "--format", "json")
    assert code == 1
    report = json.loads(out)
    assert report["skills"]["skills/helper"]["capabilities"] == {
        "added": [capability],
        "severity": "HIGH",
    }


def test_verify_reports_added_shell_without_high(locked_skill, monkeypatch, capsys):
    (locked_skill / "scripts" / "run.py").write_text("import subprocess\n", encoding="utf-8")

    code, out = _verify(monkeypatch, capsys, "skills")
    assert code == 1
    assert "  capabilities added    shell\n" in out
    assert "HIGH" not in out

    code, out = _verify(monkeypatch, capsys, "skills", "--format", "json")
    assert code == 1
    report = json.loads(out)
    assert report["skills"]["skills/helper"]["capabilities"] == {"added": ["shell"]}


def test_verify_reports_removed_capability_without_high(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "helper"
    _write_skill(
        skill,
        {
            "SKILL.md": "# Helper\n",
            "scripts/run.py": "import requests\n",
        },
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 0

    (skill / "scripts" / "run.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    code, out = _verify(monkeypatch, capsys, "skills")
    assert code == 1
    assert "  capabilities removed  network\n" in out
    assert "HIGH" not in out

    code, out = _verify(monkeypatch, capsys, "skills", "--format", "json")
    assert code == 1
    report = json.loads(out)
    assert report["skills"]["skills/helper"]["capabilities"] == {"removed": ["network"]}


def test_old_lock_without_capabilities_still_verifies(locked_skill, tmp_path, monkeypatch, capsys):
    lock_file = tmp_path / "skillshield.lock"
    data = json.loads(lock_file.read_text(encoding="utf-8"))
    del data["skills"]["skills/helper"]["capabilities"]
    lock_file.write_text(json.dumps(data), encoding="utf-8")

    assert _verify(monkeypatch, capsys, "skills") == (0, "No changes since skillshield.lock\n")


@pytest.mark.parametrize("capabilities", ["network", [1], {"network": True}])
def test_malformed_capabilities_entry_in_lock_is_refused(
    locked_skill, tmp_path, monkeypatch, capsys, capabilities
):
    lock_file = tmp_path / "skillshield.lock"
    data = json.loads(lock_file.read_text(encoding="utf-8"))
    data["skills"]["skills/helper"]["capabilities"] = capabilities
    lock_file.write_text(json.dumps(data), encoding="utf-8")

    code, out = _verify(monkeypatch, capsys, "skills")
    assert code == 2
    assert "is not a skillshield lock file" in out
