# Personal OSINT & Doxing Vulnerability Audit

A defensive self-audit workspace to systematically discover, analyze, and remediate publicly exposed personal information ("doxing surface") online.

The objective is to think like an investigator or adversary using only passive, publicly available sources—mapping how scattered digital breadcrumbs connect together—and then break those chains, minimize exposure, and harden accounts.

---

## Starting Seed Identifiers

All personal identifiers for the audit subject are stored locally in `PII/ME.md` (gitignored) rather than in tracked repository files.

Before running a discovery pass, populate or update `PII/ME.md` with your seed anchors:
- Full name (and any variants)
- Primary website(s) / domain(s)
- Primary and legacy email addresses
- Known handles / usernames

> [!CAUTION]
> **Repository Privacy Rule:** Never commit personal identifiers or raw sensitive PII (names, personal domains/emails, home addresses, phone numbers, dates of birth, government IDs, passwords, breach dumps, or third-party/family details) into git—even if this repository is private. Store your subject profile in `PII/`, raw discovery outputs in `discovery/`, and unredacted working notes in `private/` (all gitignored), and keep tracked findings redacted by data type and source.

---

## Audit Framework & Research Areas

Use the domains below to organize investigations, checklists, and scripts as this project grows:

### 1. Domain & Web Infrastructure
- **Registration & history:** Current and historical WHOIS / RDAP records, registrar privacy status, historical registrant emails/addresses.
- **DNS & mail posture:** `A`/`AAAA`, `MX`, `TXT` (SPF, DMARC, DKIM, domain verification tokens revealing third-party SaaS tools), `NS`, and historical DNS records.
- **Subdomains & certificates:** Certificate Transparency logs (e.g., `crt.sh`), passive DNS, forgotten staging/dev subdomains.
- **Web archives & site artifacts:** Wayback Machine / archive.today snapshots of older site versions, HTML source comments, RSS/Atom feeds, `robots.txt`, `sitemap.xml`, exposed `.git` or backup files, analytics/verification IDs (reverse-analytics lookups).

### 2. Email & Breach Exposure
- **Breach & paste exposure:** Reputable breach notification indexes (e.g., Have I Been Pwned) to identify compromised services and leaked field types (passwords, phone numbers, physical addresses, usernames, IP addresses).
- **Email-linked profiles:** Gravatar / Libravatar MD5/SHA256 hashes, PGP/GPG keyservers, public mailing list archives.
- **Source control leakage:** Public Git commit author/committer names and emails across GitHub, GitLab, Bitbucket, and package registries—including older commits on forgotten repos or forks.
- **Account enumeration & recovery leaks:** Services that expose masked phone numbers, backup emails, or security questions during lookup/recovery flows (note passively; do not abuse).

### 3. Handles, Accounts & Cross-Platform Pivoting
- **Username reuse:** Checking primary and discovered handle variants across developer platforms (GitHub, GitLab, npm, PyPI, Hacker News, Stack Overflow), social networks (LinkedIn, X, Bluesky, Mastodon, Reddit, Instagram), forums, and gaming/hobby sites.
- **Identity linkage:** Shared avatars (reverse image search), reused bios, cross-linked URLs, posting time zones, writing style, and legacy profiles that bridge pseudonymous handles to a real name.

### 4. Media, Documents & Metadata
- **Images:** EXIF/IPTC/XMP metadata (camera model, timestamps, GPS coordinates) on self-hosted images or platforms that do not strip metadata; visual geolocation clues (landmarks, street signs, reflections, window views, badges).
- **Documents:** PDF, DOCX, and presentation metadata (author name, local filesystem paths, software versions, creation timestamps) in resumes, slides, or hosted downloads.
- **Audio & video:** Conference talks, podcasts, livestreams, and transcripts mentioning location, employer, schedule, or personal details.

### 5. Public Records, Registries & Data Brokers
- **People-search & data brokers:** Aggregators correlating name, age/DOB, current/past addresses, phone numbers, relatives, and emails.
- **Official & professional records:** Business/company registries, domain/trademark filings, professional directories, academic publications, patents, and local public registries.

### 6. Social Graph & Indirect Exposure
- **Third-party leakage:** Information disclosed indirectly via employers, conference speaker bios, public team pages, GitHub organizations, open-source co-authors, or public posts/tags from others.
- **Security-question / social-engineering fodder:** Publicly stated hometowns, schools, pets, birthdates, travel patterns, or work history that weaken account recovery or enable spear-phishing.

### 7. Pivot Graph & Risk Synthesis
The core risk in doxing is rarely a single isolated fact—it is the **pivot chain** connecting a public anchor to sensitive data:

```text
<primary-domain>  ──►  old Git commit email  ──►  legacy forum handle  ──►  city + DOB + phone
```

Every investigation should map the pivot path so remediation can target both the **exposed data** and the **linking bridge**.

---

## Risk Scoring Rubric

Classify each discovered exposure along two axes: **Sensitivity** and **Discoverability**.

| Severity | Examples | Typical Action |
| :--- | :--- | :--- |
| **Critical** | Home address, personal mobile number, government ID, active credentials/API keys, family PII directly linked to primary identity. | Immediate removal/opt-out, credential rotation, lock down source. |
| **High** | Historical addresses, full DOB, personal/recovery email exposure, strong pivot linking pseudonymous accounts to real identity, breach records with reused passwords. | Prioritize cleanup, break pivot link, enable hardware 2FA / alias isolation. |
| **Medium** | Employer/location history, old public posts with personal context, metadata leaks (non-GPS), outdated profiles with stale contact info. | Schedule pruning, strip metadata, archive or delete unused accounts. |
| **Low** | Intended public professional presence (current bio, public portfolio, deliberately public contact email). | Document as accepted exposure; monitor for unintended drift. |

---

## Suggested Repository Structure

As investigations expand, organize files into the following layout:

```text
.
├── README.md            # Project overview, scope, framework, and risk rubric
├── AGENTS.md            # Instructions, safety guardrails, and conventions for AI agents
├── Dockerfile           # Hardened non-root image with all local OSINT & metadata CLIs
├── compose.yaml         # Docker Compose setup (read-only rootfs, dropped caps, scoped mounts)
├── .dockerignore        # Keeps PII/, discovery/, private/, and .env out of Docker builds
├── .gitignore           # Protects PII/, discovery/, private/, and raw artifacts from git
├── PII/                 # (Gitignored) Subject identity, seed identifiers (ME.md), and private reference PII
├── methodologies/       # Documentation on how discovery work is done (strategies, techniques, dorks, checklists)
├── discovery/           # (Gitignored) Outputs from running discovery strategies and techniques
├── findings/            # Redacted audit reports, pivot maps, and exposure inventory
├── remediation/         # Opt-out trackers, hardening checklists, verification logs
├── scripts/             # Passive, read-only lookup and monitoring helpers
└── private/             # (Gitignored) Local-only unredacted working notes and scratch files
```

---

## Quick Start (Docker OSINT Toolchain)

All local CLI utilities referenced in `methodologies/` and `remediation/` (`sherlock`, `maigret`, `holehe`, `ignorant`, `ghunt`, `exiftool`, `mat2`, `trufflehog`, `gitleaks`, `git-filter-repo`, `dig`, `whois`, `curl`, `jq`, `rg`) are bundled in a hardened Docker container.

```bash
# 1. Ensure local gitignored directories exist with your host user ownership
mkdir -p PII discovery private

# 2. Build and start the container in the background
docker compose up -d

# 3. Verify all installed OSINT utilities
docker compose exec osint osint-tools

# 4. Preview or run the automated passive discovery + offline post-processing pipeline
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --dry-run
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules all
docker compose exec -T osint python3 /workspace/scripts/postprocess.py --dir /workspace/discovery/$(date -u +%F)

# 5. Tear down when finished (wipes ephemeral /tmp and /home/osint caches)
docker compose down
```

**What the container isolates (and what it does not):**
- **Isolated:** Non-root user, read-only container filesystem, all Linux capabilities dropped (`cap_drop: ALL`), ephemeral `tmpfs` home/tmp (no persistent shell history or tool caches), and least-privilege mounts (`PII/` read-only, `discovery/` and `private/` read-write, no access to host `~/.ssh`, `~/.aws`, or browser profiles).
- **Not masked automatically:** Outbound network traffic still uses your host's IP address unless your host is connected to a VPN or you pass `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` via `.env` or your shell environment.

---

## Recommended Workflow

1. **Maintain seed identifiers locally:** Keep your subject profile and owned identifiers in `PII/ME.md` (never tracked in git).
2. **Plan a focused pass:** Pick one audit domain (e.g., domain infrastructure or public Git metadata) and document the strategy in `methodologies/`.
3. **Collect passively:** Run passive checks and public searches, saving raw outputs to `discovery/` with exact sources and dates.
4. **Verify attribution:** Separate confirmed hits from namesake collisions.
5. **Log redacted findings:** Record the exposure type, pivot chain, severity, and source in `findings/` (never commit raw PII).
6. **Remediate & re-verify:** Track opt-outs, deletions, metadata scrubbing, and account hardening in `remediation/`, then re-check on a cadence to catch re-indexing or regressions.
