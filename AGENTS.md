# AGENTS.md

Guidelines for AI agents assisting with this personal OSINT and doxing vulnerability self-audit repository.

---

## 1. Mission & Context

This repository is a **defensive self-OSINT and personal OPSEC** workspace belonging to the repository owner (documented locally in `PII/ME.md`, which is gitignored). Its purpose is identifying where the owner's own personal information is exposed online, mapping how public identifiers connect together, and systematically reducing their doxing and social-engineering attack surface.

---

## 2. First-Run Onboarding (`PII/ME.md` Check)

Before starting any discovery, research, or audit work, check whether `PII/ME.md` exists.

- **If `PII/ME.md` does not yet exist, your first task is to onboard the user:**
  1. Ask the user for the personal identity details they want to use as search seeds (such as their full name and common variants, websites/domains, current and legacy email addresses, known handles/usernames, and any optional disambiguation notes).
  2. Explicitly reassure the user that any information they share will be saved locally in `PII/ME.md`, which is gitignored via `.gitignore`, and will **not** be committed to the repository or copied into tracked files.
  3. Once provided, create `PII/ME.md` and verify `PII/` is ignored by git before running any discovery tasks.

---

## 3. Scope & Authorization Boundaries

- **Read `PII/ME.md` for the authorized subject:** Before conducting discovery or audit analysis, read `PII/ME.md` to obtain the authorized subject's name and seed identifiers. Never copy those identifiers into tracked repository files.
- **Authorized subject only:** Limit all investigation, querying, and analysis strictly to the repository owner and identifiers explicitly listed in `PII/ME.md` or provided by the user in conversation.
- **No third-party profiling:** Do **not** investigate, profile, or record PII about family members, friends, colleagues, employers' staff, or unrelated people who share the owner's name.
  - If a third party is incidentally mentioned on a page that exposes the owner's data, note only the *risk category* (e.g., "data broker lists relatives") without recording their names or details.
  - If a result belongs to a different person with the same name (namesake collision), mark it as a false positive / unverified collision and stop pursuing it.
- **Passive, lawful OSINT only:**
  - Use only public, passive, read-only techniques (public web pages, search engines, DNS/RDAP, Certificate Transparency logs, web archives, public Git repos, reputable breach-notification APIs).
  - Do **not** perform active exploitation, unauthorized access, credential testing, password-reset/recovery enumeration abuse, CAPTCHA/paywall/auth bypassing, scraping that violates explicit access controls, or downloading/indexing raw stolen breach dumps.
- **Confirm before external side effects:** Never submit opt-out forms, send takedown emails, modify external accounts, or make authenticated API requests on the user's behalf without explicit confirmation.

---

## 4. Data Hygiene & Privacy Rules (Strict)

This repository must never become a dox file itself—nor leak the owner's identity in tracked files.

- **Never commit personal identifiers or raw sensitive PII** into tracked files (`README.md`, `AGENTS.md`, `methodologies/`, `findings/`, `remediation/`, `scripts/`, etc.). Restricted data includes:
  - The owner's real name, personal domains, personal email addresses, and personal handles (keep these in `PII/ME.md`)
  - Home or historical residential addresses
  - Personal phone numbers
  - Full dates of birth
  - Government / tax / license / financial identifiers
  - Passwords, password hashes, API keys, or session tokens
  - Names or contact details of family members or private associates
- **Use structured redaction in tracked files:** Document *what* is exposed, *where* it appears (redacting identifying URL segments if needed), and *how* it was reached—without copying personal identifiers or sensitive values into git.
  - Examples: `[REDACTED: PRIMARY_DOMAIN]`, `[REDACTED: PRIMARY_EMAIL]`, `[REDACTED: HANDLE]`, `[REDACTED: HOME_ADDRESS]`, `[REDACTED: MOBILE_PHONE]`, `[REDACTED: FULL_DOB]`, `[REDACTED: RELATIVE_LIST]`, `[REDACTED: LEGACY_EMAIL]`.
- **Keep PII, discovery outputs, and raw working data out of git (`PII/`, `discovery/`, `private/`):**
  - Store the subject profile, seed identifiers, and personal reference data under `PII/` (gitignored), starting with `PII/ME.md`.
  - Write outputs produced by running discovery strategies and techniques under `discovery/` (gitignored).
  - Write any other unredacted scratch notes or local-only exports under `private/` (gitignored).
  - Never `git add -f` anything inside `PII/`, `discovery/`, or `private/`.
- **Check diffs before finishing:** Whenever modifying repository files, inspect `git status` and `git diff` to verify no accidental PII or files from `PII/`, `discovery/`, or `private/` are tracked.

---

## 5. Analytical Rigor & Evidence Standards

- **Never conflate correlation with confirmation.** Label every link or finding with an explicit confidence level:
  - **Confirmed:** Cryptographic, authoritative, or self-declared link (e.g., hosted on an owned domain from `PII/ME.md`, linked from a confirmed profile, matching an owned email in commit metadata).
  - **Probable:** Multiple independent corroborating signals (matching avatar, bio, timeline, domain, and technical niche).
  - **Unverified / Possible Collision:** Shared name or handle only; requires user confirmation before expanding.
- **Always record the pivot chain.** Show the exact path from a seed identifier to the exposure (e.g., `[REDACTED: PRIMARY_DOMAIN] -> GitHub profile -> public commit email -> Gravatar -> secondary handle`). Breaking pivot chains is often more effective than playing whack-a-mole with aggregators.
- **Timestamp and cite everything.** Use ISO dates (`YYYY-MM-DD`), exact sources (redacted in tracked files if containing personal identifiers, unredacted in `discovery/`), and exact commands/queries used so findings can be audited and re-verified after remediation.
- **Prefer remediation over mere collection.** Every High or Critical finding should include concrete, actionable steps (e.g., opt-out URL, git history rewrite / noreply email, WHOIS privacy, DNS TXT cleanup, account deletion, metadata stripping).

---

## 6. Standard Templates & Conventions

### Directory Conventions
- `PII/` — Gitignored directory holding the owner's personal identifiers and private reference data (notably `PII/ME.md`). Never commit files from `PII/` to git.
- `methodologies/` — Tracked documentation on how discovery work is performed: strategies, techniques, search dorks, threat models, checklists, and tool guides (kept free of personal identifiers).
- `discovery/` — Gitignored output directory for results generated from running the strategies and techniques documented in `methodologies/` (raw lookup dumps, search outputs, screenshots, exports). Never commit files from `discovery/` to git.
- `findings/` — Redacted findings logs, exposure inventories, and pivot graphs (e.g., `findings/YYYY-MM-DD-<topic>.md`).
- `remediation/` — Prioritized backlog, opt-out status trackers, and post-fix verification notes.
- `scripts/` — Passive, read-only helper scripts (must accept target identifiers as CLI args/env vars or read from `PII/` at runtime—never hardcoded—be rate-limited, transparent about outbound endpoints, and write raw output to `discovery/` or `private/`).
- `private/` — Gitignored local-only workspace for miscellaneous unredacted notes and scratch artifacts.

### Finding Entry Template
When logging a finding in `findings/`, use this structure (redacting any personal identifiers in tracked files):

```markdown
### [FINDING-NNN] Short Descriptive Title

- **Date Observed:** YYYY-MM-DD
- **Category:** Domain/Infra | Email/Breach | Handle/Social | Code/Git | Media/Metadata | Public Records | Social Graph
- **Confidence:** Confirmed | Probable | Unverified
- **Severity:** Critical | High | Medium | Low
- **Status:** Open | In Progress | Remediated | Accepted Risk
- **Pivot Chain:** `Seed` -> `Intermediate Artifact` -> `Exposure`
- **Source:** `<Redacted URL or passive lookup command; full details in discovery/>`
- **Exposed Data Types:** e.g., `[REDACTED: HOME_ADDRESS]`, `[REDACTED: PHONE]`, public email, bio metadata
- **Risk Summary:** Why this matters in a doxing or social-engineering scenario.
- **Remediation Steps:**
  1. Concrete step to remove/redact the source or break the pivot.
  2. Verification step to confirm remediation.
```

---

## 7. Container-First Execution & Script Guidelines

All OSINT CLI utilities (such as `sherlock`, `maigret`, `holehe`, `ignorant`, `ghunt`, `exiftool`, `mat2`, `trufflehog`, `gitleaks`, `git-filter-repo`, `dig`, `whois`, `curl`, `jq`) are packaged in the repository's hardened Docker container (`Dockerfile` + `compose.yaml`).

- **Always use the Docker container for OSINT operations:**
  - Ensure the container is running (`docker compose up -d`) and execute tools via `docker compose exec -T osint <command>` (or `docker compose run --rm osint <command>` for one-shot ephemeral runs).
  - Do **not** install OSINT packages onto the host OS or run OSINT collection tools directly on the host when Docker is available.
  - Before executing, verify the host directories `PII/`, `discovery/`, and `private/` exist so bind mounts keep host user ownership.
- **Container OPSEC boundaries:**
  - The container runs as non-root `osint` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, ephemeral `tmpfs` for `/tmp` and `/home/osint`, and least-privilege mounts (`/workspace/PII:ro`, `/workspace/discovery:rw`, `/workspace/private:rw`, `/workspace/scripts:ro`).
  - `.dockerignore` excludes `PII/`, `discovery/`, `private/`, and `.env*` so personal data never enters the Docker build context.
  - **Network caveat:** Container egress still uses the host IP unless the host runs a VPN or `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` is configured. Remind the user before active external lookups if IP masking matters for their threat model.

When adding automation to `scripts/`:
- **Passive only:** Stick to standard lookups (DNS, RDAP, `crt.sh`, HTTP headers, local EXIF/PDF inspection, local Git author scans, official public APIs).
- **No silent external leakage:** Clearly document every external domain/API a script queries so the owner knows what third parties see their queries.
- **Safe defaults:** Never hardcode credentials, domains, emails, names, or other PII in scripts; accept inputs via arguments/config from `/workspace/PII/` or environment variables (`.env` is gitignored) and direct any raw outputs to `/workspace/discovery/` (or `/workspace/private/`).
- **Container-ready dependencies:** Prefer tools already included in `Dockerfile` (verified via `docker compose exec -T osint osint-tools`); if adding a new CLI tool, add it to `Dockerfile` rather than installing on the host.
