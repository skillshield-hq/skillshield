"""URLs for the per-rule documentation pages under ``docs/rules/``.

Each rule gets a page at ``docs/rules/<rule-id>.md``. Until a rule has one,
its link points at the index, ``docs/rules/README.md``, so a link never
leads to a page that does not exist yet. When a page lands, add its rule
id to :data:`RULE_PAGES`; ``tests/test_rule_pages.py`` fails if the set
and the pages on disk drift apart.
"""

from __future__ import annotations

RULE_DOC_BASE = "https://github.com/skillshield-hq/skillshield/blob/main/docs/rules"

# Rule ids that have a page in docs/rules/. Keep in step with the files on
# disk; the test in tests/test_rule_pages.py enforces both directions.
RULE_PAGES = frozenset({"SG-001"})


def rule_doc_url(rule_id: str) -> str:
    """The documentation URL for a rule: its page, or the index if it has none."""
    if rule_id in RULE_PAGES:
        return f"{RULE_DOC_BASE}/{rule_id}.md"
    return f"{RULE_DOC_BASE}/README.md"
