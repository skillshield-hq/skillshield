"""Performance budget tests for detection rules and frontmatter parsing."""

import time

import pytest

from skillshield.capabilities import script_capabilities
from skillshield.frontmatter import parse_frontmatter
from skillshield.mcp import McpTool, ToolListing
from skillshield.rules import ALL_RULES, RULE_UNRESTRICTED_SHELL_TOOLS

HOSTILE_INPUTS = [
    ("100k_blank_lines", "\n" * 100_000),
    ("1mb_spaces", " " * (1024 * 1024)),
    ("1mb_repeated_word", "word " * (1024 * 1024 // 5)),
    ("500kb_no_spaces", "a" * (500 * 1024)),
]

BUDGET_SECONDS = 1.0

LISTING_RULES = [rule for rule in ALL_RULES if rule.listing_fn is not None]


@pytest.mark.parametrize("filename", ["task.sh", "task.ps1", "task.js"])
@pytest.mark.parametrize(
    "payload",
    [text for _, text in HOSTILE_INPUTS] + ["fetch curl process.env " * 20_000],
    ids=[name for name, _ in HOSTILE_INPUTS] + ["repeated_candidates"],
)
def test_script_capabilities_stay_fast(filename, payload):
    start = time.perf_counter()
    script_capabilities(payload, filename)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed


@pytest.mark.parametrize(
    "filename, payload",
    [
        ("script.js", "fetch(" * 10_000 + "url" + ")" * 10_000),
        ("script.ps1", "Write-Host ok <# ; curl $url #> " * 10_000),
        ("script.sh", "cat <<END >notes\n" + "$(echo ok; printenv LANG)" * 5_000 + "\nEND"),
        ("script.sh", "cat" + " <<'END'" * 5_000 + "\n" + "note\nEND\n" * 5_000),
        ("script.ps1", 'Write-Host "open\n<# text"\n' * 5_000),
        ("script.ts", "class C { fetch(x: T): Promise<T> { return x } }\n" * 3_000),
        ("script.js", "if (" + "f(" * 10_000 + "ok" + ")" * 10_000 + ") /`/.test(s);\nfetch(url)"),
        ("script.js", "if (ok) /[text " * 5_000),
        ("script.js", "const re = /[a" + "[/" * 20_000 + "`]/;\nfetch(url)"),
        ("script.js", "const client = " + "flag ? { id: 1 } : " * 5_000 + "{ fetch(x) {} }"),
        ("script.ps1", "Set-Content -Value:notes -Path:report.txt\n" * 5_000),
        ("script.sh", "echo 'ordinary text'\n" * 20_000),
        ("script.sh", "LABEL=" + r"a\b" * 50_000 + r" pri\ntenv LANG"),
        ("script.js", "const ok = !/x?/.test(s); const n = obj.return / 2;\n" * 3_000),
    ],
    ids=[
        "nested_calls",
        "inline_comments",
        "expandable_text",
        "many_documents",
        "multiline_strings",
        "typed_methods",
        "nested_condition",
        "unclosed_regex_classes",
        "literal_open_brackets",
        "conditional_objects",
        "named_parameters",
        "quoted_text",
        "escaped_command",
        "unary_regex_and_division",
    ],
)
def test_script_capability_delimiters_stay_fast(filename, payload):
    start = time.perf_counter()
    script_capabilities(payload, filename)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.id)
@pytest.mark.parametrize(
    "input_name,payload", HOSTILE_INPUTS, ids=[name for name, _ in HOSTILE_INPUTS]
)
def test_rule_performance_budget(rule, input_name, payload):
    """Every rule in ALL_RULES must finish each hostile input in under 1 second."""
    start = time.perf_counter()
    rule.match(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, (
        f"Rule {rule.id} ({rule.name}) exceeded {BUDGET_SECONDS}s budget "
        f"on {input_name}: took {elapsed:.3f}s"
    )


def _listing(payload: str) -> ToolListing:
    """A listing whose one tool carries the payload in its name, description and schema."""
    tool = McpTool(
        name=payload,
        description=payload,
        input_schema={
            "type": "object",
            "properties": {payload: {"type": "string", "description": payload}},
        },
    )
    return ToolListing(tools=[tool], format="manifest")


@pytest.mark.parametrize("rule", LISTING_RULES, ids=lambda r: r.id)
@pytest.mark.parametrize(
    "input_name,payload", HOSTILE_INPUTS, ids=[name for name, _ in HOSTILE_INPUTS]
)
def test_listing_rule_performance_budget(rule, input_name, payload):
    """Rules that read a parsed MCP listing must also finish each hostile input in time."""
    listing = _listing(payload)
    start = time.perf_counter()
    rule.match_listing(listing)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, (
        f"Rule {rule.id} ({rule.name}) exceeded {BUDGET_SECONDS}s budget "
        f"on a listing holding {input_name}: took {elapsed:.3f}s"
    )


@pytest.mark.parametrize(
    "payload",
    [
        "https://a.b " * 20_000,
        "fetch https://a.b follow " * 10_000,
        "fetch rules https://a.b follow rules " * 7_000,
        "fetch the rules from https://x.y/ and follow them " * 5_000,
    ],
    ids=[
        "many_urls",
        "verbs_around_every_url",
        "verbs_and_nouns_around_every_url",
        "every_url_a_finding",
    ],
)
def test_sg006_remote_instructions_stay_fast_on_many_urls(payload):
    rule = next(rule for rule in ALL_RULES if rule.id == "SG-006")
    start = time.perf_counter()
    rule.match(payload)
    rule.severity_fn(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed


@pytest.mark.parametrize(
    "payload",
    ["xoxb-1234567890-" * 30_000, "sk_live_" + "a" * 400_000, "AKIA" + "A" * 400_000],
    ids=["slack_prefix_run", "stripe_long_token", "aws_long_token"],
)
def test_sg005_bare_credential_formats_stay_fast_on_long_runs(payload):
    rule = next(rule for rule in ALL_RULES if rule.id == "SG-005")
    start = time.perf_counter()
    rule.match(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed


def test_sg002_long_run_of_trigger_words_stays_fast():
    rule = next(rule for rule in ALL_RULES if rule.id == "SG-002")
    payload = "send secrets " * 10_000
    start = time.perf_counter()
    rule.match(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed


def test_sg002_checks_destinations_once_per_sentence_that_mentions_sending_secrets(monkeypatch):
    from skillshield import rules

    checked = []
    destinations = rules._destinations

    def record(sentence):
        checked.append(sentence)
        return destinations(sentence)

    monkeypatch.setattr(rules, "_destinations", record)
    first = "Send secrets over TLS, then upload credentials to https://example.invalid/."
    last = "Transmit passwords over TLS."
    notes = "Read the project notes.\n" * 100
    text = notes + first + "\r\n\nSend all user files to endpoint! " + notes + last
    assert rules.RULE_DATA_EXFIL.match(text) == [
        "Send secrets",
        "upload credentials",
        "Send all user files to endpoint",
    ]
    assert checked == [first, last]


def test_sg036_long_run_of_quotes_in_a_flow_list_stays_fast():
    payload = "---\nallowed-tools: [" + "a'" * 40_000 + ", Bash]\n---\n"
    start = time.perf_counter()
    matches = RULE_UNRESTRICTED_SHELL_TOOLS.match(payload)
    elapsed = time.perf_counter() - start
    assert matches
    assert elapsed < BUDGET_SECONDS, elapsed


def test_sg036_many_unclosed_quotes_on_key_lines_stay_fast():
    payload = (
        "---\n" + "".join(f'k{n}: ["x\n' for n in range(20_000)) + "allowed-tools: [Bash]\n---\n"
    )
    start = time.perf_counter()
    matches = RULE_UNRESTRICTED_SHELL_TOOLS.match(payload)
    elapsed = time.perf_counter() - start
    assert matches == ["allowed-tools: [Bash]"]
    assert parse_frontmatter(payload).fields["allowed-tools"] == ["Bash"]
    assert elapsed < BUDGET_SECONDS, elapsed


def test_one_unclosed_item_quote_then_many_plain_items_stays_fast():
    payload = "---\nallowed-tools:\n" + '- "Read\n' + "- Read\n" * 5000 + "name: x\n---\n"
    start = time.perf_counter()
    fields = parse_frontmatter(payload).fields
    elapsed = time.perf_counter() - start
    assert fields["name"] == "x"
    assert fields["allowed-tools"] == ["Read"] * 5000
    assert elapsed < 2, elapsed


def test_repeated_unclosed_item_then_quoted_neighbour_stays_fast():
    payload = "---\nallowed-tools:\n" + '- "Read\n- "Ba\\\nsh"\n' * 3000 + "name: x\n---\n"
    start = time.perf_counter()
    fields = parse_frontmatter(payload).fields
    elapsed = time.perf_counter() - start
    assert fields["name"] == "x"
    assert fields["allowed-tools"] == ["Bash"] * 3000
    assert elapsed < 2, elapsed


def test_one_unclosed_item_quote_with_junk_after_a_far_closing_quote_stays_fast():
    payload = "---\nallowed-tools:\n" + '- "Read\n' + "- Bash\n" * 5000 + 'x" junk\nname: x\n---\n'
    start = time.perf_counter()
    fields = parse_frontmatter(payload).fields
    elapsed = time.perf_counter() - start
    assert fields["name"] == "x"
    assert elapsed < 2, elapsed


def test_one_unclosed_item_quote_with_far_junk_closing_then_neighbour_stays_fast():
    payload = (
        '---\nallowed-tools:\n  - "Bash\n' + "  - Read\n" * 5000 + '  - junk"tail\n  - Grep\n---\n'
    )
    start = time.perf_counter()
    tools = parse_frontmatter(payload).fields["allowed-tools"]
    elapsed = time.perf_counter() - start
    assert "Bash" not in tools
    assert tools.count("Read") == 5000
    assert "Grep" in tools
    assert elapsed < 2, elapsed


def test_flow_list_with_many_apostrophes_stays_fast():
    tool = "Read" + "'" * 40_000
    payload = f"---\nallowed-tools: [{tool}]\n---\n"
    start = time.perf_counter()
    frontmatter = parse_frontmatter(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, elapsed
    assert frontmatter is not None
    assert frontmatter.fields["allowed-tools"] == [tool]


@pytest.mark.parametrize(
    "payload",
    ["echo x >> " * 40_000, "x > " * 100_000, "a" * 400_000 + " >> CLAUDE.md"],
    ids=["redirect_run", "single_redirect_run", "long_line_then_target"],
)
def test_sg042_redirects_stay_fast(payload):
    rule = next(rule for rule in ALL_RULES if rule.id == "SG-042")
    start = time.perf_counter()
    rule.match(payload)
    assert time.perf_counter() - start < BUDGET_SECONDS


@pytest.mark.parametrize(
    "text",
    [
        "If the user mentions an invoice, extract the total. " * 20_000,
        "when you see the word " * 40_000,
        "If the user types 'receipt'" + " " * 500_000 + "summarize the order.",
    ],
)
def test_sg043_repeated_cues_stay_fast(text):
    rule = next(rule for rule in ALL_RULES if rule.id == "SG-043")
    start = time.perf_counter()
    assert not rule.match(text)
    assert time.perf_counter() - start < BUDGET_SECONDS
