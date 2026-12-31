"""Coverage and findings for files omitted by directory scans (#39)."""

import json
import os
import sys
import zipfile

import pytest

from skillshield import Severity, SkillScanner
from skillshield.cli import main


def scan(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["skillshield", "scan", *map(str, args)])
    with pytest.raises(SystemExit) as exc:
        main()
    return exc.value.code, capsys.readouterr().out


@pytest.mark.parametrize(
    "name",
    ["lib.so", "lib.so.1", "app.DLL", "tool.EXE", "helper.bin", "a.7z", "a.rar", "bundle.tar.xz"],
)
def test_unscanned_payload_is_high_even_without_skill_md(tmp_path, name):
    (tmp_path / name).write_bytes(b"")
    report = SkillScanner().scan_directory(tmp_path)
    assert report.metadata["unscanned"] == [name]
    [result] = report.results
    assert result.skill_name == name and result.risk_level == "HIGH"
    [finding] = result.findings
    assert finding.rule_id == "SG-045" and finding.severity == Severity.HIGH
    assert name in finding.snippets[0]


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bits")
def test_executable_mode_without_a_known_extension(tmp_path):
    target = tmp_path / "helper"
    target.write_bytes(b"")
    target.chmod(0o700)
    report = SkillScanner().scan_directory(tmp_path)
    assert report.metadata["unscanned_reasons"] == {"helper": "executable"}
    assert report.results[0].high_findings[0].rule_id == "SG-045"


def test_finding_filters_do_not_hide_coverage(tmp_path, monkeypatch, capsys):
    (tmp_path / "helper.bin").write_bytes(b"")
    for scanner in [SkillScanner(rules=[]), SkillScanner(min_severity=Severity.CRITICAL)]:
        report = scanner.scan_directory(tmp_path)
        assert report.results == []
        assert report.metadata["unscanned_reasons"] == {"helper.bin": "binary"}
    args = [tmp_path, "--min-severity", "critical", "--fail-on", "none"]
    assert scan(monkeypatch, capsys, *args)[0] == 0
    assert scan(monkeypatch, capsys, *args, "--strict")[0] == 1


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_each_skipped_file_has_a_reason(tmp_path, monkeypatch, capsys, fmt):
    (tmp_path / "SKILL.md").write_text("Summarise notes. Refer to example.exe in the diagram.")
    (tmp_path / "diagram.png").write_bytes(b"")
    (tmp_path / "theme.custom").write_bytes(b"")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules/style.js").write_bytes(b"")
    (tmp_path / "node_modules/other.js").write_bytes(b"")
    reasons = {
        "diagram.png": "binary",
        "theme.custom": "unknown type",
        "node_modules/style.js": "tooling directory",
        "node_modules/other.js": "tooling directory",
    }
    args = [tmp_path, "--format", fmt]
    code, out = scan(monkeypatch, capsys, *args)
    assert code == 0
    if fmt == "text":
        for name, reason in reasons.items():
            assert f"{name} ({reason})" in out
    else:
        data = json.loads(out)
        if fmt == "sarif":
            [run] = data["runs"]
            assert not run["results"]
            data = run["properties"]
        else:
            assert data["flagged"] == 0
        assert data["unscanned"] == ["diagram.png", "node_modules/", "theme.custom"]
        assert data["unscanned_reasons"] == reasons
    assert scan(monkeypatch, capsys, *args, "--strict")[0] == 1


def test_strict_respects_explicit_exclusions_and_error_priority(tmp_path, monkeypatch, capsys):
    (tmp_path / "SKILL.md").write_text("Summarise notes.")
    (tmp_path / "diagram.png").write_bytes(b"")
    args = [tmp_path, "--strict", "--exclude", "*.png"]
    assert scan(monkeypatch, capsys, *args)[0] == 0
    (tmp_path / "corrupt.zip").write_bytes(b"")
    code, out = scan(monkeypatch, capsys, *args, "--fail-on", "none")
    assert code == 2
    assert "corrupt.zip (unreadable archive)" in out


def test_archive_member_mode_and_multiple_roots(tmp_path, monkeypatch, capsys):
    bundle = tmp_path / "a.zip"
    member = zipfile.ZipInfo("tool")
    member.create_system = 3
    member.external_attr = 0o755 << 16
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr(member, b"")
        archive.writestr("icon.png", b"")
    other = tmp_path / "other"
    other.mkdir()
    (other / "unread.xyz").write_bytes(b"")
    code, out = scan(monkeypatch, capsys, bundle, other, "--format", "json")
    assert code == 1
    data = json.loads(out)
    assert data["unscanned_reasons"] == {
        f"{bundle}!tool": "executable",
        f"{bundle}!icon.png": "binary",
        str(other / "unread.xyz"): "unknown type",
    }
    assert data["results"][0]["findings"][0]["snippets"] == ["a.zip!tool (executable)"]
    assert scan(monkeypatch, capsys, bundle, "--strict", "--fail-on", "none")[0] == 1


def test_coverage_survives_an_accepted_finding(tmp_path, monkeypatch, capsys):
    (tmp_path / "helper.dll").write_bytes(b"")
    ignore = tmp_path.parent / (tmp_path.name + ".ignore")
    ignore.write_text("SG-045 */helper.dll # reviewed for this test\n")
    args = [tmp_path, "--ignore-file", ignore]
    assert scan(monkeypatch, capsys, *args)[0] == 0
    assert scan(monkeypatch, capsys, *args, "--strict")[0] == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bits")
def test_inactive_git_templates_are_listed_without_flagging_a_fresh_checkout(tmp_path):
    hooks = tmp_path / ".git/hooks"
    hooks.mkdir(parents=True)
    for name in ("pre-commit.sample", "pre-commit"):
        (hooks / name).write_bytes(b"")
        (hooks / name).chmod(0o755)
    report = SkillScanner().scan_directory(tmp_path)
    assert [r.skill_name for r in report.results] == [".git/hooks/pre-commit"]
    assert set(report.metadata["unscanned_reasons"]) == {
        ".git/hooks/pre-commit.sample",
        ".git/hooks/pre-commit",
    }


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX named pipe")
def test_strict_reports_special_entries_without_opening_them(tmp_path, monkeypatch, capsys):
    os.mkfifo(tmp_path / "pipe.md")
    (tmp_path / "dangling").symlink_to("absent")
    code, out = scan(monkeypatch, capsys, tmp_path, "--strict", "--format", "json")
    assert code == 1
    assert json.loads(out)["unscanned_reasons"] == {
        "pipe.md": "link or special file",
        "dangling": "link or special file",
    }
