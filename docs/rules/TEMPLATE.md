# SG-XXX: Rule Name

<!--
Copy this file to docs/rules/SG-XXX.md and replace SG-XXX with the rule ID. Then:
- add the ID to RULE_PAGES in src/skillshield/rule_docs.py;
- remove it from RULES_WITHOUT_PAGE in tests/test_rule_pages.py;
- link the page in the table in docs/rules/README.md.
Keep the headings as they are: tests/test_rule_pages.py reads them, and scans both examples.
Delete this comment.
-->

- **Severity:** HIGH
- **Tags:** `the-rule-tags`, `owasp-ast01`

## What it catches

In plain words, what the rule matches, and the nearest thing it leaves alone.

## Why it matters

What the pattern lets an attacker do. Link to a published report where there is one; [Threat coverage](../threat-coverage.md) has the sources.

## Malicious example

```text
A short example that this rule flags. Defang it: example.com, dummy keys, nothing that runs.
```

## Safe example

```text
A near miss: similar words for an ordinary reason, which this rule must not flag.
```

## How to fix it

What the author of the skill should change, and what to do if the finding is safe.

## OWASP mapping

| List | Entry |
|---|---|
| Agentic Applications | ASI00 Name |
| Agentic Skills | AST01 Malicious Skills |
| MCP | MCP00 Name |

Copy the entries from the rule's row in [Rules and scoring](../rules.md), and leave out a list that does not apply.

## Known gaps

- What the rule is known to miss, with a link to the open issue. Write "None recorded." if there is none.
