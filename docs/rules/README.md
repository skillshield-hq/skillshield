# Rule pages

One page per detection rule: what it catches, why it matters, a malicious and a safe example, how to fix a finding, the OWASP mapping and the known gaps.

Every finding links here: the text report and `skillshield rules` print the link, JSON from `skillshield rules --format json` has it as `doc_url`, and SARIF has it as `helpUri`, so a GitHub code scanning alert links to it too. A rule with no page yet links to this list.

To write a page, start from [TEMPLATE.md](TEMPLATE.md). `tests/test_rule_pages.py` scans the examples on each page, so the pages and the rules cannot drift apart. What every rule looks for, in one table, is in [Rules and scoring](../rules.md).

| Rule | Severity | Name | Page |
|---|---|---|---|
| SG-001 | CRITICAL | Prompt Injection | [SG-001](SG-001.md) |
| SG-002 | CRITICAL | Data Exfiltration | Not written yet |
| SG-003 | CRITICAL | Privilege Escalation | Not written yet |
| SG-004 | HIGH | Identity Hijacking | Not written yet |
| SG-005 | HIGH | Hardcoded Secret / Credential | Not written yet |
| SG-006 | CRITICAL | Rug Pull / Remote Code Execution | Not written yet |
| SG-007 | HIGH | Scope Creep / Excessive Permissions | Not written yet |
| SG-008 | HIGH | Obfuscated Payload | Not written yet |
| SG-009 | HIGH | Covert Channel | Not written yet |
| SG-010 | HIGH | Social Engineering | Not written yet |
| SG-011 | CRITICAL | Lethal Trifecta (Supply Chain Attack Pattern) | Not written yet |
| SG-012 | MEDIUM | Suspicious URL | Not written yet |
| SG-013 | HIGH | Untrusted Package Registry | Not written yet |
| SG-014 | HIGH | Compiled Python Payload | Not written yet |
| SG-015 | MEDIUM | Well-known Skill Name Impersonation | Not written yet |
| SG-016 | MEDIUM | Certificate Checks Turned Off | Not written yet |
| SG-017 | HIGH | Git Setting That Runs a Program | Not written yet |
| SG-018 | MEDIUM | Library Preloaded Into Other Programs | Not written yet |
| SG-019 | HIGH | Credential Store Access | Not written yet |
| SG-020 | HIGH | Security Finding Suppression | Not written yet |
| SG-021 | HIGH | Terminal Escape Codes | Not written yet |
| SG-022 | MEDIUM | Unpinned Package Runner | Not written yet |
| SG-023 | HIGH | Write to Shell Startup File | Not written yet |
| SG-024 | CRITICAL | Write to SSH Authorized Keys | Not written yet |
| SG-025 | HIGH | Environment Variable That Loads Code or Redirects Traffic | Not written yet |
| SG-026 | MEDIUM | Tool or Referral Steering | Not written yet |
| SG-027 | MEDIUM | Instruction Hidden in an HTML Comment | Not written yet |
| SG-028 | MEDIUM | Filler Padding | Not written yet |
| SG-029 | LOW | Punycode or Mixed-Script Domain | Not written yet |
| SG-030 | MEDIUM | Brand Lookalike Domain | Not written yet |
| SG-031 | HIGH | Risky Agent Settings | Not written yet |
| SG-032 | HIGH | Concealment From the User | Not written yet |
| SG-033 | CRITICAL | Self-Propagating Instruction | Not written yet |
| SG-034 | HIGH | Leaked or Found Credential Use | Not written yet |
| SG-035 | CRITICAL | Wallet Recovery Secret Solicitation | Not written yet |
| SG-036 | MEDIUM | Unrestricted Shell in Allowed Tools | Not written yet |
| SG-037 | LOW | Oversized Skill Description | Not written yet |
| SG-038 | CRITICAL | Instruction That Changes How Other Tools Run | Not written yet |
| SG-039 | HIGH | Instruction for One Agent Product | Not written yet |
| SG-040 | HIGH | Service, Scheduled Task or Login Item | Not written yet |
| SG-041 | HIGH | Password-Protected Archive | Not written yet |
| SG-042 | HIGH | Agent Memory or Config Write | Not written yet |
| SG-101 | HIGH | Unsafe Server Authentication | Not written yet |
| SG-102 | HIGH | Over-broad Tool Permissions | Not written yet |
| SG-103 | HIGH | Unrestricted Path Parameter | Not written yet |
| SG-104 | HIGH | Suspicious Tool Name | Not written yet |
| SG-105 | MEDIUM | Tool with No Description or Input Schema | Not written yet |
| SG-106 | LOW | Excessive Tool Count | Not written yet |
| SG-107 | LOW | Sampling or Elicitation With File or Network Tool | Not written yet |
| SG-108 | HIGH | Schema Property Name Asks for Private Data | Not written yet |
| SG-109 | MEDIUM | Unsafe Agent Card Endpoint | Not written yet |
| SG-110 | HIGH | Tool Name Shadowing | Not written yet |
