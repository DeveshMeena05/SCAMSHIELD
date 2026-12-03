# Threat model
Assets: message contents, tokens, findings, approval records.
Risks: false positives, malicious message content, token theft, forged local requests, duplicate actions, accidental deletion, data leakage.
Mitigations: no automatic deletion; treat messages as untrusted data; local-only binding; OS secret store for tokens; bind approvals to exact source/item/action; revalidate before execution; audit actions; fail closed on unsupported connectors.
Known gaps: this is a development MVP, not production-hardened; no production-grade API authentication; no real provider connectors enabled; heuristic scores are not calibrated.
