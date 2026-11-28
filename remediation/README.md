# Remediation & Hardening Runbooks

Actionable playbooks for prioritizing, containing, removing, and preventing exposures surfaced during discovery.

## Runbook Index

| Runbook | Focus | When to Use |
| :--- | :--- | :--- |
| [Triage & Remediation Playbook](triage-and-remediation.md) | Tier 1 immediate containment (stealer logs, credit bans, SIM-swap locks, secret rotation), Tier 2 search de-indexing, biometric & data-broker opt-outs, GitHub cleanup, and Tier 3 statutory suppressions (AU/QLD guide). | Immediately after discovery flags any High/Critical findings, and during planned cleanup passes. |
| [Proactive Hardening & Cadence](hardening-and-cadence.md) | Identity compartmentalization, per-site email aliasing (SimpleLogin vs. addy.io), 3–6 month recurring review checklist, and legal/incident escalation paths (AU guide). | Ongoing posture hardening and active doxing/abuse response. |

## Privacy Reminder

Keep personal opt-out reference numbers, submission dates tied to personal URLs, and sensitive evidence strictly out of git (store in `private/` or `discovery/`). Only track generic runbooks or redacted status logs here.
