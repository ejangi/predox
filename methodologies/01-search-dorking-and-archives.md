# 01 — Search Engines, Dorking & Post-Cache Web Archives

**Objective:** Surface indexed mentions, buried documents, contact leaks, exposed hosting files, and historical snapshots of deleted or edited pages across search engines and independent web archives.

**Seed Inputs (`PII/ME.md`):** Full name & variants, cities/regions, employers, emails, phone formats, handles, personal/legacy domains.

**Mode:** Sterile browser (no personal logins, VPN enabled).

**Output Target:** `discovery/YYYY-MM-DD-01-search-archives.md` (gitignored)

---

## 1. Search Engine Syntax Rules

- **Google:**
  - Never put a space after an operator's colon (`site:linkedin.com`, not `site: linkedin.com`).
  - Wrap `OR` groups in parentheses when combining them with other operators.
- **Bing:**
  - Always repeat core queries on Bing—it often indexes lower-authority local directories and documents Google omits.
  - Use uppercase `OR` and `NOT`; keep queries concise (Bing evaluates only the first 10 terms).

---

## 2. Core Search Dork Templates

Replace placeholders at runtime from `PII/ME.md`:

| Audit Objective | Search Dork Template | What It Uncovers |
| :--- | :--- | :--- |
| **Exact name + location/workplace** | `"First Last" ("City" OR "Region" OR "Employer")` | Local news, club rosters, directories, conference/speaker bios |
| **Proximity correlation** | `"First Last" AROUND(5) ("address" OR "phone" OR "handle")` | Pages where name appears within 5 words of contact details or an alias |
| **Exposed documents & CVs** | `"First Last" (filetype:pdf OR filetype:docx OR filetype:xlsx)` | Uploaded resumes, invoices, club minutes, spreadsheets (download to inspect metadata in Tactic 04) |
| **Targeted platform sweeps** | `(site:reddit.com OR site:linkedin.com OR site:facebook.com) "handle"` | Indexed social profiles and comments without signing in |
| **Email & phone leaks** | `"email@domain.com" OR "0412 345 678" OR "0412345678" OR "+61412345678"` | Public contact lists, paste mirrors, WHOIS scrapes, old forum posts |
| **Exclude high-ranking noise** | `"First Last" -site:linkedin.com -site:company.com` | Obscure third-party mentions buried beneath expected professional profiles |
| **Personal domain hygiene** | `site:yourdomain.com (intitle:"index of" OR inurl:.git OR filetype:env)` | Exposed directory listings, configuration files, backups, or `.git` folders |

---

## 3. Historical Pages: Post-Cache Web Archives (2024–2026 Update)

> [!NOTE]
> Older OSINT guides recommend `cache:example.com` on Google or Bing. Both are retired: Google removed public "Cached" links and disabled `cache:` in 2024, and Bing retired its cache links and operator in December 2024. The `noarchive` meta tag no longer controls Google cache display (though other archivers may still honor it).

Audit historical captures using independent archives instead:

1. **Internet Archive Wayback Machine (`https://web.archive.org`):**
   - Look up personal domains, old blogs, and social profile URLs directly across multiple years—especially snapshots captured *before* privacy settings were tightened or contact pages were scrubbed.
   - Check Google's three-dot *"About this result"* → *"More about this page"* link, which now points directly to Wayback Machine captures.
2. **Archive.today (`https://archive.today` / `https://archive.is`):**
   - Check whether anyone manually saved an on-demand copy of a specific post, profile, resume, or forum thread.

---

## 4. Pivot & Follow-Up

- Download any discovered PDFs/DOCX/XLSX files locally for metadata inspection under [04 — Visual, Metadata & Fitness](04-visual-metadata-and-fitness.md).
- Add any newly discovered legacy emails, handles, or domains to `PII/ME.md` and feed them into [02 — Account Enumeration](02-account-enumeration.md) and [03 — Breaches & Infostealer Logs](03-breaches-and-stealer-logs.md).
- Record exact URLs of unwanted search snippets and archived snapshots for de-indexing/exclusion in [remediation/triage-and-remediation.md](../remediation/triage-and-remediation.md).
