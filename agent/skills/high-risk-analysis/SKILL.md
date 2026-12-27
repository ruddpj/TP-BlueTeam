---
name : high-risk-analysis
description: analyze supplied high-risk events and produce a factual, evidence-backed assessment
---

# High-Risk Event Analysis Skill

## Objective
The objective is to analyze a bounded set of supplied high-risk events and explain which facts show why the events are noteworthy. The skill prioritizes explicit risk fields, then correlates timestamps, assets, users, IP addresses, processes, and other behavior preserved in the event fields.

The result must contain only confirmed findings supported by the supplied events. Do not create attack hypotheses or speculate about intent, attribution, malware, campaign, or future activity.

## Step 1: Establish the risk context
Start with the triggering alert and every matched event. For each event, identify:
- `@timestamp`
- `event.risk_score`
- `soc.risk.status`
- `soc.risk.reasons`
- The triggering rule, alert, or host context already supplied

Distinguish the event risk score and status from the risk reasons. State that the status is high only when `soc.risk.status` is explicitly high.

## Step 2: Extract and normalize evidence
Extract relevant values from the available fields, including:
- Hostnames, asset identifiers, and affected system roles
- Source, destination, and client IP addresses
- Usernames and authentication details
- Process names, parent processes, command lines, and file hashes
- Domain, URL, DNS, HTTP, and network fields
- `event.category`, `event.action`, `event.outcome`, and `event.kind`

Preserve exact field names and values. Normalize casing or formats only when necessary for comparison, and keep the original value visible in the evidence.

## Step 3: Correlate in chronological order
Sort every supplied event by `@timestamp`. Keep repeated and duplicate events as separate entries; do not deduplicate them. For each event, correlate it with:
- The triggering alert time
- Other events on the same host or asset
- Shared users, source IPs, destination IPs, processes, hashes, domains, or URLs
- The sequence of actions and outcomes
- The supplied risk score and risk reasons

Explain direct relationships only when the matching field or value is present in the data. Do not infer ownership, authorization, malice, success, or compromise beyond what the fields establish.

## Step 4: Reporting
Present a concise executive summary followed by an evidence table.

| Timestamp | Asset/user | Event behavior | Risk field | Exact evidence |
| :--- | :--- | :--- | :--- | :--- |
| Exact `@timestamp` | Host, asset, or user values | Action or observed behavior | Score, status, or reason field and value | Relevant field names and exact values |

The summary should state:
- Which supplied events were analyzed
- The highest visible risk score and the presence or absence of a high-risk status
- The most direct factual relationships between events
- Which relevant fields are missing or ambiguous

After the table, state additional context that remains unknown. Do not fill gaps with assumptions.

## Step 5: Investigation gaps
When useful, suggest investigation queries or fields to review. Limit suggestions to questions that follow directly from missing or ambiguous supplied data.

Examples of acceptable suggestions:
- Review a named host's process or authentication logs across a stated time range
- Check whether a named IP appears in DNS or network telemetry
- Compare a named process or hash with a stated historical baseline

Do not present a query or follow-up as if it would confirm a finding.

## Guardrails
- **Facts only:** Do not generate hypotheses, scenarios, predicted next steps, or inferred attacker intent.
- **Ground every finding:** Cite exact field names and values from the supplied events.
- **Preserve chronology:** Keep the first and latest relevant timestamps, and retain repeated events as separate entries.
- **No external lookups:** Use only supplied event fields and local context already included in the supplied data.
- **No remediation:** Do not recommend blocking, isolation, credential resets, or containment actions.
- **No severity assignment:** Do not assign, upgrade, or downgrade severity; provide the separate severity skill with evidence if needed.
- **No cross-skill execution:** Do not perform IOC enrichment, MITRE ATT&CK mapping, or incident reporting in this skill.
- **Report uncertainty:** Explicitly mark missing, malformed, contradictory, or ambiguous fields as unknown.
- **Do not invent context:** Do not infer reputation, geolocation, ownership, malware family, campaign, authorization, or outcome when absent.