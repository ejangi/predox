# Methodologies — Menu of Self-OSINT Tactics

This directory breaks defensive self-OSINT into focused, repeatable playbooks. Each file is designed to be read and executed independently—either manually or by an AI agent—using the authorized seed identifiers stored locally in `PII/ME.md` (gitignored).

## Quick-Reference Tactic Menu

| # | Playbook | Primary Seeds Used | Mode / Tools | Output Target (`discovery/`) | Cadence |
| :- | :--- | :--- | :--- | :--- | :--- |
| **00** | [OPSEC, Threat Model & Analysis](00-opsec-and-analysis.md) | All seeds | Planning, sterile browser/VPN, Obsidian | `discovery/YYYY-MM-DD-00-scope.md` | Before every audit |
| **01** | [Search Dorking & Web Archives](01-search-dorking-and-archives.md) | Name, handles, emails, phone, domains | Web (Google, Bing, Wayback Machine, Archive.today) | `discovery/YYYY-MM-DD-01-search-archives.md` | Quarterly |
| **02** | [Account Enumeration (Handles, Email, Phone)](02-account-enumeration.md) | Handles, emails, phone | CLI + Web (WhatsMyName, Sherlock, Maigret, Holehe, Epieos, GHunt, Ignorant) | `discovery/YYYY-MM-DD-02-accounts.md` | Semi-annual |
| **03** | [Data Breaches & Infostealer Logs](03-breaches-and-stealer-logs.md) | Emails, handles, domains, phone | Web / API (HIBP, Hudson Rock, DeHashed, IntelX) | `discovery/YYYY-MM-DD-03-breaches.md` | Continuous alerts + quarterly |
| **04** | [Visual, Biometric, Metadata & Fitness](04-visual-metadata-and-fitness.md) | Photos/avatars, public docs, fitness handles | CLI + Web (ExifTool, FOCA, TinEye, PimEyes, FaceCheck.ID, Lenso.ai, Protevio, Strava) | `discovery/YYYY-MM-DD-04-visual-metadata.md` | Quarterly |
| **05** | [Social Graph & Stylometry](05-social-graph-and-stylometry.md) | Public profiles, real-name & pseudonymous writing | Manual / Passive review | `discovery/YYYY-MM-DD-05-social-graph.md` | Semi-annual |
| **06** | [Technical Footprint (Git, Domains, DNS, Home Net)](06-technical-footprint.md) | Domains, Git handles, emails, home IP, Wi-Fi SSID | CLI + Web (Git, TruffleHog, Gitleaks, RDAP/WHOIS, `crt.sh`, `dig`, Shodan, Censys, GrayhatWarfare) | `discovery/YYYY-MM-DD-06-technical-footprint.md` | Quarterly |
| **07** | [Public Records & Data Brokers](07-public-records.md) | Legal name, addresses, business/ABN, property | Web / Registries (Global brokers + Australia & Queensland guide) | `discovery/YYYY-MM-DD-07-public-records.md` | Semi-annual |

---

## Next Stage: Remediation & Hardening

Once discovery surfaces exposures, move to the runbooks in `remediation/`:
- [Triage & Remediation Playbook](../remediation/triage-and-remediation.md) — Immediate containment, search de-indexing, biometric & data-broker opt-outs, GitHub cleanup, and statutory registry suppression.
- [Proactive Hardening & Cadence](../remediation/hardening-and-cadence.md) — Identity compartmentalization, email aliasing, recurring review schedule, and incident escalation paths.

---

## Execution Conventions

1. **Read `PII/ME.md` first** (and onboard the user if it does not exist yet—see `AGENTS.md`).
2. **Run all CLI tools via the Docker container:** Start with `docker compose up -d` and execute commands through `docker compose exec -T osint <command>` (or `docker compose run --rm osint <command>`). See [README.md](../README.md) for container setup and VPN/proxy notes.
3. **Keep tracked files clean:** Never write personal identifiers or findings into `methodologies/`, `remediation/`, or `scripts/`.
4. **Write all outputs and findings to `discovery/`** (gitignored), timestamped with ISO dates (`YYYY-MM-DD`), exact queries/commands, and observed URLs.
5. **Loop on new seeds:** Whenever a tactic uncovers a forgotten email, legacy handle, old domain, or former name, add it to `PII/ME.md` and re-run earlier tactics against it.
6. **Log structured findings in `discovery/`:** Consolidate verified findings (whether targeted or end-to-end) into a dated summary under `discovery/` (e.g., `discovery/YYYY-MM-DD-findings.md`) using the template in `AGENTS.md`.
