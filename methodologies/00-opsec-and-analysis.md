# 00 — OPSEC, Threat Modeling & Analysis Discipline

**Objective:** Establish a safe collection environment, define clear threat goals, inventory seed identifiers, and apply disciplined attribution and link-analysis standards before running discovery tactics.

**Output Target:** `discovery/YYYY-MM-DD-00-scope.md` (gitignored)

---

## 1. Threat Model Categories

Before running queries, decide which exposure scenarios matter most:

1. **De-anonymizing exposure:** Linking a pseudonymous account (forum handle, Reddit account, gaming tag, side blog) to a real-world legal identity.
2. **Targeting exposure:** Surfacing physical addresses, phone numbers, daily routines, workplaces, or compromised credentials that enable stalking, swatting, SIM swapping, or financial fraud.
3. **De-legitimizing exposure:** Exposing forgotten posts, sensitive images, court listings, or private records usable for extortion, reputational harm, or tailored spear-phishing.

Write your audit objective in one sentence (e.g., *"Can a stranger starting only with my public handle or website locate my home address, breached credentials, or pseudonymous accounts?"*) and set a firm time box.

---

## 2. The Six-Stage Self-OSINT Cycle

Tools break and disappear; structured tradecraft stays durable:

1. **Planning:** Define the objective, scope, and time box; update your seed inventory in `PII/ME.md`.
2. **Collection:** Favor passive, read-only lookups (no notifications or interaction with target accounts) before semi-active checks, combining manual dorks with local CLI enumeration.
3. **Processing:** Deduplicate results, normalize identifiers (e.g., strip dots and `+` tags from Gmail addresses; format phone numbers in both local and E.164 international syntax), and log exact URLs with UTC timestamps.
4. **Analysis:** Map links into an identity graph, score attribution confidence across independent signals, and document exact pivot chains.
5. **Remediation:** Triage by exploitability and turnaround time; execute immediate containment alongside opt-outs, suppressions, and hardening.
6. **Feedback & Recurring Review:** Repeat sweeps every 3–6 months, because data brokers re-scrape public records and face search engines index newly posted photos.

---

## 3. Audit OPSEC Safeguards

Running a self-audit carelessly distorts results (personalized search rankings, logged-in profile views) and leaks fresh correlated data to third-party portals.

- **Use a sterile environment:** Run browser checks inside a dedicated VM or isolated browser profile with no personal accounts signed in, tracker blocking enabled, and cookies cleared regularly.
- **Use the bundled hardened Docker container for CLI tools:** Run all CLI enumeration, DNS/WHOIS, Git scanning, and metadata tools inside `compose.yaml` (`docker compose up -d && docker compose exec -T osint <cmd>`). It isolates tool execution from your host filesystem/credentials, drops all Linux capabilities, mounts `PII/` read-only, and wipes tool caches/history on `docker compose down`.
- **Mask your collection IP:** Docker containers still exit via your host IP unless routed through a host VPN or proxy (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`). Route audit traffic through a reputable no-log VPN so lookup platforms do not associate your home IP address with the selectors you test.
- **Prefer local CLI tools over web uploaders:** Online enrichment portals, third-party transform servers, and web metadata viewers receive whatever identifiers or files you submit. Prefer local open-source tools (ExifTool, Sherlock, Maigret, Holehe, TruffleHog, Gitleaks, Obsidian) whenever feasible.
- **Protect the audit dossier:** Consolidating every leak, legacy address, and anonymous handle into one place creates a ready-made "master dox." Keep raw artifacts in gitignored `PII/`, `discovery/`, and `private/` on encrypted local storage, never copy plaintext leaked passwords into notes, and purge raw artifacts once remediation is verified.

---

## 4. Seed Identifier Inventory Checklist (Store in `PII/ME.md`)

Ensure `PII/ME.md` captures the selectors an adversary might start with or pivot into:

- Full legal name, middle names, maiden/former names, nicknames, and common misspellings
- All current and historical email addresses (personal, work, university, legacy/throwaway)
- Current and past phone numbers (local and international E.164 formats)
- Current and previous residential addresses (for verification only—never commit to git)
- Every username/handle variation (numbers, birth years, underscores, dots, dashes)
- Personal and legacy domain names
- Primary profile avatars and clear front-facing photographs (local references only)
- Key affiliations (employers, registered business names, company/tax IDs such as ABN/ACN, clubs)

---

## 5. Attribution & Verification Discipline

Common names and reused handles generate heavy false positives. Always separate:
- **Facts:** Directly observed data with URL/command and timestamp.
- **Inferences:** What an adversary could plausibly conclude.
- **Recommendations:** Concrete actions to remove the source or break the pivot.

### Five-Signal Attribution Rubric
Score whether two accounts or records belong to the same person using independent signals:
1. **Profile photo overlap** (strongest single corroborator)
2. **Matching biographical details** (city, employer, school, timeline)
3. **Overlapping mutual connections / social circle**
4. **Explicit reciprocal or domain links**
5. **Stylometric alignment** (distinctive phrasing, regional spelling, posting hours)

- **3+ independent signals:** High-confidence / Confirmed attribution.
- **1–2 signals:** Probable — requires corroboration before pivoting further.
- **0 supporting signals:** Unverified / likely namesake or handle collision — stop pursuing.

---

## 6. Identity & Pivot Graphing

- **Obsidian (recommended for self-audits):** Free, local-first, requires no cloud account, and keeps sensitive graphs strictly on disk. Create one Markdown note per entity (person, email, handle, domain, address, breach) linked with `[[wikilinks]]`; Graph View exposes high-connectivity "hub" vulnerabilities (e.g., one legacy email tying together dozens of accounts). Community templates such as WebBreacher's `obsidian-osint-templates` provide ready-made schemas.
- **Maltego Community Edition (CE) (optional alternative):** Desktop link analysis via transforms and machines, but CE meters monthly credits, caps results per run, omits premium breach data, and sends input entities to third-party transform servers.
