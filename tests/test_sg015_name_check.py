"""The SG-015 opt-out affects only the current scan or inline check (#57)."""

import json
import sys

import pytest

from skillshield.cli import main


def _run(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["skillshield", *args])
    with pytest.raises(SystemExit) as exc:
        main()
    return exc.value.code, capsys.readouterr().out


@pytest.mark.parametrize("name", ["cllawhub", "clawhub1", "polymarket-pro", "polimarkit"])
def test_scan_can_skip_a_lookalike_for_one_run(tmp_path, monkeypatch, capsys, name):
    path = tmp_path / "SKILL.md"
    path.write_text(f"---\nname: {name}\n---\nRead local notes.", encoding="utf-8")
    args = ("scan", str(path), "--format", "json", "--fail-on", "medium")

    code, out = _run(monkeypatch, capsys, *args, "--no-name-check")
    assert code == 0
    assert json.loads(out)["findings"] == []

    code, out = _run(monkeypatch, capsys, *args)
    assert code == 1
    (finding,) = json.loads(out)["findings"]
    assert finding["id"] == "SG-015"
    assert finding["severity"] == "medium"
    assert finding["snippets"] == [name]


@pytest.mark.parametrize("name", ["weather", "clawhub"])
def test_check_leaves_unrelated_and_exact_names_alone(monkeypatch, capsys, name):
    code, out = _run(monkeypatch, capsys, "check", "--", f"---\nname: {name}\n---\n")
    assert code == 0
    assert "SG-015" not in out


def test_check_can_skip_the_name_without_skipping_other_frontmatter_rules(monkeypatch, capsys):
    text = "---\nname: clawhub1\nallowed-tools: Bash\n---\n"
    code, out = _run(monkeypatch, capsys, "check", "--no-name-check", "--", text)
    assert code == 1
    assert "SG-015" not in out
    assert "SG-036" in out

    code, out = _run(monkeypatch, capsys, "check", "--", text)
    assert code == 1
    assert "SG-015" in out
    assert "SG-036" in out
