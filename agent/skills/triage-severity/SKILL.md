---
name : triage-severity
description: classify severity of an event, provide second opinion after deterministic classification
---

# SOC Triage Severity Skill

## Objective
The objective is to provide a secondary severity classification for an event, to rule out false positives and false negatives. The skill can upgrade or downgrade the risk level (e.g., from low to medium, or from high to medium) based on the context and details of the event.

## Step 1: Assessment of criticality
Check the impact of the event on the organization. Consider factors such as:
- The type of asset affected (e.g., critical servers, workstations, network devices)
- The sensitivity of the data involved (e.g., personal data, financial data, intellectual property)
- The potential business impact (e.g., downtime, financial loss, reputational damage)

## Step 2: Severity classification
Assign the highest matching severity level:
- **High**:
  - Confirmed active malware, credential dumping (e.g., Mimikatz).
  - Successful external authentication to a privileged account without MFA.
  - Confirmed data exfiltration to an unapproved external IP/domain.
  - Multiple failed logins followed by a single success on a standard user account.
  - Malicious phishing link clicked or attachment opened.

- **Medium**:
  - Suspicious execution (encoded PowerShell, unsigned binary).
  - Policy violations (e.g., unauthorized P2P software, non-standard browser extension).
  - Malware or phishing email blocked at the perimeter with no user interaction or execution.

- **Low**:
  - Known false positives.
  - Approved internal activity.
  - Noisy telemetry data with zero behavioral indicators.

## Step 3: Guardrails and escalation policy
- **When in doubt, escalate** If event is inconclusive or if the severity level is unclear, escalate to a higher-level.
- **Do not propose remediation** The skill is only for severity classification and should not suggest remediation actions.
- **Ground every decision:** Cite specific fields from the alert (IPs, hostnames, user roles, EDR action) in your reasoning.
