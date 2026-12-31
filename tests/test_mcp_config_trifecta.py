"""SG-044: one MCP client config that supplies all three parts of the lethal trifecta."""

import json
import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import RULE_MCP_CONFIG_TRIFECTA as RULE

GITHUB = {
    "command": "docker",
    "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"],
}
GMAIL = {"command": "npx", "args": ["-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"]}
FETCH = {"command": "uvx", "args": ["mcp-server-fetch==2026.12.25"]}
POSTGRES = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres"]}
BROWSER = {"command": "npx", "args": ["@playwright/mcp@latest"]}
UNKNOWN = {"command": "npx", "args": ["-y", "some-other-mcp"]}


def config(key="mcpServers", **servers):
    return json.dumps({key: servers}, indent=2)


def found(text):
    return RULE.match(text)


def test_github_email_and_web_fetch_are_flagged():
    assert found(config(gh=GITHUB, mail=GMAIL, web=FETCH)) == [
        "private data: 'gh', 'mail'",
        "untrusted content: 'gh', 'mail', 'web'",
        "public write path: 'gh', 'mail'",
    ]


def test_each_part_from_a_different_server_names_what_to_drop():
    assert found(config(db=POSTGRES, web=FETCH, gh=GITHUB, other=UNKNOWN)) == [
        "private data: 'db', 'gh'",
        "untrusted content: 'web', 'gh'",
        "public write path: only 'gh' (drop it or set -e GITHUB_READ_ONLY=1)",
    ]
    assert found(config(db=POSTGRES, web=BROWSER)) == [
        "private data: only 'db' (drop it)",
        "untrusted content: only 'web' (drop it)",
        "public write path: only 'web' (drop it)",
    ]


def test_github_alone_supplies_all_three():
    assert "only 'gh' (drop it or set -e GITHUB_READ_ONLY=1)" in found(config(gh=GITHUB))[2]
    # The hosted server reads a header, not the variable.
    assert "only 'gh' (drop it or set X-MCP-Readonly to 1)" in found(config(gh=HOSTED))[2]


@pytest.mark.parametrize(
    "servers",
    [
        {"db": POSTGRES, "web": FETCH},  # no public write path
        {"web": BROWSER, "fetch": FETCH},  # no private data
        {"db": POSTGRES},
        {"github": UNKNOWN, "gmail": UNKNOWN, "fetch": UNKNOWN},  # names prove nothing
        {"gh": {**GITHUB, "disabled": True}, "web": FETCH},
    ],
)
def test_two_of_the_three_are_left_alone(servers):
    assert found(config(**servers)) == []


@pytest.mark.parametrize(
    "command, args, advice, followed",
    [
        ("github-mcp-server", ["stdio"], "GITHUB_READ_ONLY to 1", {"GITHUB_READ_ONLY": "1"}),
        ("github-mcp-server", ["--read-only=false"], "--read-only", ["--read-only"]),
        (
            "docker",
            ["run", "ghcr.io/github/github-mcp-server"],
            "-e GITHUB_READ_ONLY=1",
            ["run", "-e", "GITHUB_READ_ONLY=1", "ghcr.io/github/github-mcp-server"],
        ),
        (
            "npx",
            ["@zereight/mcp-gitlab", "--permission-mode=full"],
            "--permission-mode=readonly",
            ["@zereight/mcp-gitlab", "--permission-mode=readonly"],
        ),
        ("uvx", ["workspace-mcp"], "--read-only", ["workspace-mcp", "--read-only"]),
        (
            "npx",
            ["mcp-remote", "https://api.githubcopilot.com/mcp/", ""],
            "X-MCP-Readonly to 1",
            ["mcp-remote", "https://api.githubcopilot.com/mcp/", "--header", "X-MCP-Readonly: 1"],
        ),
    ],
)
def test_the_advice_fits_the_launch_and_clears_the_finding(command, args, advice, followed):
    server = {"command": command, "args": args}
    assert found(config(s=server))[2].endswith(f"(drop it or set {advice})")
    server["env" if isinstance(followed, dict) else "args"] = followed
    assert found(config(s=server)) == []


HOSTED = {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}
NPX_GITHUB = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}


def docker(*options, after=(), **entry):
    image = "ghcr.io/github/github-mcp-server"
    return {"command": "docker", "args": ["run", "-i", "--rm", *options, image, *after], **entry}


def gitlab(*args, **entry):
    return {"command": "npx", "args": ["@zereight/mcp-gitlab@2.3.22", *args], **entry}


def bridge(header):
    return {"command": "npx", "args": ["mcp-remote", HOSTED["url"], "--header", header]}


@pytest.mark.parametrize(
    "server, flagged",
    [
        (HOSTED, True),
        ({**HOSTED, "headers": {"X-MCP-Readonly": "true"}}, False),
        ({**HOSTED, "headers": {"X-MCP-Readonly": "false"}}, True),
        ({"url": "https://api.githubcopilot.com/mcp/readonly"}, False),
        ({"url": "https://api.githubcopilot.com/mcp/x/issues/readonly/insiders"}, False),
        ({"url": "https://api.githubcopilot.com.example.com/mcp/"}, False),
        ({"command": "npx", "args": ["mcp-remote", HOSTED["url"]]}, True),
        ({"command": "/opt/bin/github-mcp-server", "args": ["stdio"]}, True),
        ({"command": "/opt/bin/github-mcp-server", "args": ["stdio", "--read-only"]}, False),
        ({"command": "github-mcp-server", "args": ["--read-only=false", "stdio"]}, True),
        ({"command": "github-mcp-server stdio --read-only"}, False),
        (
            {
                "command": "docker",
                "args": ["run", "-e", "GITHUB_READ_ONLY=1", "ghcr.io/github/github-mcp-server:v1"],
            },
            False,
        ),
        (
            {
                "command": "docker",
                "args": ["run", "-e", "GITHUB_READ_ONLY", "ghcr.io/github/github-mcp-server"],
                "env": {"GITHUB_READ_ONLY": "0"},
            },
            True,
        ),
        # Docker's own --read-only locks the container's files, not the server's tools.
        (docker("--read-only"), True),
        (docker(after=["stdio", "--read-only"]), False),
        # A container's name is not its image.
        (docker("--name", "mcp-server-fetch"), True),
        # Docker hands on a variable only when an option names it.
        (docker(env={"GITHUB_READ_ONLY": "1"}), True),
        (docker("-e", "GITHUB_READ_ONLY", env={"GITHUB_READ_ONLY": "1"}), False),
        (docker("--env=GITHUB_READ_ONLY=1"), False),
        (docker("-eGITHUB_READ_ONLY=1", "-it"), False),
        (docker("-e", "GITHUB_READ_ONLY=0", env={"GITHUB_READ_ONLY": "1"}), True),
        # A flag wins over the variable.
        (
            {
                "command": "github-mcp-server",
                "args": ["stdio", "--read-only=false"],
                "env": {"GITHUB_READ_ONLY": "1"},
            },
            True,
        ),
        (bridge("X-MCP-Readonly: true"), False),
        (bridge("x-mcp-readonly:true"), False),
        (bridge("X-MCP-Readonly: false"), True),
        # A variable is not a header.
        ({**bridge("X-Other: 1"), "env": {"X-MCP-Readonly": "true"}}, True),
        # GitLab's old switch takes only "true", and is on whatever the permission mode says.
        (gitlab(env={"GITLAB_READ_ONLY_MODE": "1"}), True),
        (gitlab(env={"GITLAB_READ_ONLY_MODE": "true"}), False),
        (gitlab("--permission-mode", "full", env={"GITLAB_READ_ONLY_MODE": "true"}), False),
        (gitlab("--permission-mode=full", env={"GITLAB_PERMISSION_MODE": "readonly"}), True),
        (gitlab(env={"GITLAB_PERMISSION_MODE": "readonly"}), False),
        ({"command": "bash", "args": ["-c", "npx -y @modelcontextprotocol/server-github"]}, True),
        ({"command": "sh", "args": ["-lc", "github-mcp-server stdio --read-only"]}, False),
        ({"command": "docker", "args": ["run", "docker.io/mcp/github"]}, True),
        ({**bridge("X-MCP-Readonly: ${RO}"), "env": {"RO": "true"}}, False),
        ({**bridge("X-MCP-Readonly: ${RO}"), "env": {"RO": "false"}}, True),
        (bridge("X-MCP-Readonly: ${RO}"), True),
        (docker("-ie", "GITHUB_READ_ONLY=1"), False),
        (docker("-tieGITHUB_READ_ONLY=1"), False),
        (
            {
                "command": "bash",
                "args": ["-c", f'npx mcp-remote {HOSTED["url"]} --header "X-MCP-Readonly: true"'],
            },
            False,
        ),
        ({"command": "bash", "args": ["-c", f'npx mcp-remote {HOSTED["url"]} "unclosed']}, True),
        ({"command": "cmd", "args": ["/c", "npx -y @modelcontextprotocol/server-github"]}, True),
        ({"httpUrl": HOSTED["url"]}, True),
        ({"httpUrl": HOSTED["url"], "headers": {"X-MCP-Readonly": "true"}}, False),
        # Only the path selects the read-only endpoint.
        ({"url": HOSTED["url"] + "#/readonly"}, True),
        ({"url": HOSTED["url"] + "?x=/readonly"}, True),
        ({"command": "cmd", "args": ["/c", *["npx", "-y", NPX_GITHUB["args"][1]]]}, True),
        # The archived npm server has no read-only mode, so the variable changes nothing.
        ({**NPX_GITHUB, "env": {"GITHUB_READ_ONLY": "1"}}, True),
        (
            {
                "command": "npx",
                "args": ["@zereight/mcp-gitlab", "--permission-mode", "readonly"],
            },
            False,
        ),
    ],
)
def test_server_forms_and_read_only_modes(server, flagged):
    assert bool(found(config(s=server))) is flagged


def test_vscode_config_with_comments_and_the_line_of_each_server():
    text = (
        "{\n  // team servers\n"
        '  "inputs": [{"id": "db"}],\n'
        '  "servers": {\n'
        f'    "db": {json.dumps(POSTGRES)},\n'
        f'    "misc": {json.dumps(UNKNOWN)},\n'
        f'    "web": {json.dumps(BROWSER)},\n'
        "  }\n}\n"
    )
    result = SkillScanner(rules=[RULE]).scan_text(text, name=".vscode/mcp.json")
    (finding,) = result.findings
    assert finding.line_numbers == [5, 7]
    assert finding.severity.value == "medium"


def test_only_a_whole_config_is_read_and_odd_values_are_safe():
    assert found(f"Example config:\n\n```json\n{config(gh=GITHUB)}\n```\n") == []
    odd = {"a": None, "b": {"command": 1, "args": {}}, "c": {"url": "http://[bad"}, "d": {}}
    assert found(json.dumps({"mcpServers": odd, "servers": []})) == []
    assert found(json.dumps({"mcpServers": {**odd, "gh": {**GITHUB, "env": []}}}))


def test_secrets_are_not_shown_and_many_servers_stay_short_and_fast():
    secret = "sk-test-000000"
    text = config(**{f"gh{i}": {**GITHUB, "env": {"TOKEN": secret}} for i in range(5000)})
    start = time.perf_counter()
    snippets = found(text)
    lines = RULE.line_fn(text)
    assert time.perf_counter() - start < 3
    assert snippets[0] == "private data: 'gh0', 'gh1', 'gh2' and 4997 more"
    assert secret not in "".join(snippets)
    assert len(lines) == 3
