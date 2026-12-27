---
name : ioc-enrichment
description: correlate IOCs across matched events and add context from available event fields and local threat intelligence
---

# IOC Enrichment Skill

## Objective
The objective is to correlate multiple individual events within the supplied context window and add evidence-backed context to indicators of compromise (IOCs). The skill extracts IP addresses, domains, URLs, file hashes, and processes, deduplicates them, and identifies relationships across the matched events.

## Step 1: Extraction and normalization
Extract IOCs from the available alert and matched-event fields, including:
- `source.ip`, `destination.ip`, and `client.ip`
- Domains and URLs from DNS, HTTP, or network fields
- File hashes from process or file telemetry
- Process names and command lines
- Relevant fields such as `@timestamp`, hostname, user, `event.category`, `event.outcome`, `process.name`, `process.parent.name`, and `url.path`

Normalize each IOC and remove duplicates. If the same indicator appears in multiple roles, report all roles in one row rather than creating separate records.

## Step 2: Context correlation
Correlate indicators across all events in the bounded context window. Consider:
- Repeated occurrence of the same IOC
- Matches in the local threat-intelligence dictionary
- GeoIP metadata already present in the event
- Presence on an affected host or for an affected user
- Timing relative to the triggering alert
- Direct malicious or suspicious behavior in process, network, URL, DNS, or authentication fields
- Relationships between external and internal indicators

For IP addresses, check `@metadata.threat_intel.source_ip`, `@metadata.threat_intel.destination_ip`, and `@metadata.threat_intel.client_ip`. A feed/provider value is provenance about a local match, not proof that the event is malicious.

## Step 3: Confidence assessment
Assign confidence based on the available evidence:
- **High**: repeated occurrence with direct suspicious behavior, a local threat-feed match, and correlation to a relevant host or time window.
- **Medium**: one or more supporting relationships, such as a feed match, repeated activity, or affected-asset correlation, but with incomplete context.
- **Low**: the indicator appears only once or is weakly related to the alert.
- **Unknown**: the indicator is malformed, not preserved in the available fields, or cannot be correlated with confidence.

Private, loopback, link-local, multicast, and reserved IP addresses should normally be omitted. Include them only when they are correlated with an external IOC or suspicious behavior, and mark them as internal-context indicators.

## Step 4: Reporting
Present the result as a table with one row per deduplicated indicator:

| Indicator | Type | Roles | Feed match | GeoIP context | Correlated context | Confidence | Caveats |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Exact normalized value | IP/domain/URL/hash/process | Source/destination/client/other | Provider or `not_found` | Available GeoIP fields only | Hosts, users, event count, timing, and supporting fields | High/medium/low/unknown | Missing, ambiguous, stale, or internal context |

State explicitly if no IOCs, no threat-feed matches, or insufficient context are found.

## Guardrails
- **Do not use external lookups:** Use only supplied event fields, existing local threat-intelligence matches, and GeoIP or MITRE context already available to the workflow.
- **Do not propose remediation:** Do not suggest blocking, isolation, credential reset, or other response actions.
- **Do not assign or change severity:** Provide enrichment and evidence for the separate severity skill.
- **Ground every conclusion:** Cite exact field names and values that support the table entry.
- **Do not invent context:** Do not infer reputation, ownership, malware family, campaign, geolocation, or feed matches when they are absent.
- **Pass evidence forward:** Include relevant behavior and indicator relationships for the MITRE ATT&CK mapping skill, but do not map techniques yourself.
- **Report uncertainty:** Clearly distinguish confirmed event values from inferred relationships and missing data.
