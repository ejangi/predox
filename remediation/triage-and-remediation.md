# Risk Triage & Systematic Remediation Playbook

Do **not** panic-delete accounts immediately after an audit. Deleting a profile does not erase already-crawled facial recognition fingerprints or Wayback Machine snapshots, and hasty deletions can lock you out of downstream verification or recovery workflows.

Instead, capture source URLs/evidence first, then execute remediation in order of **exploitability severity** and **turnaround time** (instant technical containment first, multi-week opt-outs and statutory suppressions in parallel).

---

## Tier 1 — Immediate Exploitation Containment (Day 1)

Close live account-takeover, financial-fraud, and SIM-swap vectors first:

### 1. Neutralize Infostealer & Breach Exposures
- **If HIBP or Hudson Rock flags an infostealer log:** Assume the affected device was compromised.
  1. Clean or wipe the infected machine first.
  2. From a **clean device**, rotate every saved password (starting with primary email, password manager, banking, and cloud accounts).
  3. **Explicitly revoke all active sessions / sign out all devices** across email, banking, cloud, and social accounts to invalidate stolen session cookies (which bypass MFA).
- Migrate from SMS 2FA to an authenticator app (TOTP) or hardware security key (FIDO2/WebAuthn).

### 2. Rotate Leaked Code Secrets Before Rewriting Git History
- If TruffleHog or Gitleaks flags an active credential in a repository, **revoke and rotate it at the provider immediately** (automated scrapers harvest new commits within seconds).
- Inspect provider audit/access logs (e.g., AWS CloudTrail, Stripe, GitHub) for unauthorized usage before cleaning Git history.

### 3. Place Credit Report Bans (Regional Guide — Australia)
If identity documents or full personal details leaked, request a free **credit report ban**:
- Following Experian's absorption of illion's consumer credit bureau (April 2026), Australia operates **two** consumer credit reporting bodies:
  - **Equifax:** `https://www.equifax.com.au/eform/submit/credit_ban03`
  - **Experian:** `https://www.experian.com.au/consumer/request-a-ban`
- Initial ban lasts **21 days** and is free to extend for **12 months** (supporting evidence such as a police or `cyber.gov.au` report number may be requested).
- Instruct one bureau to pass your request to the other, and opt into free attempted-access alerts.
- Note: A ban blocks new credit checks; existing fraudulent listings must be disputed separately.

### 4. Harden Mobile Service Against SIM Swaps (Regional Guide — Australia)
- Under ACMA's *Customer Identity Authentication Determination 2022* and *Mobile Number Pre-Porting Standard*, Australian telcos must enforce MFA before SIM swaps or number ports and must provide **enhanced fraud-mitigation protections** (high-risk flagging, transaction pauses, restricted MFA channels, change alerts) when customers report fraud risk.
- Contact your mobile carrier to activate enhanced fraud protections and set a verbal account passphrase/PIN.

---

## Tier 2 — Search De-Indexing, Biometric Opt-Outs & Source Scrubbing

Work two fronts in parallel for third-party leaks: request **search de-indexing** *and* request **removal at the hosting site**.

### 1. Google Search De-Indexing & Web Archive Exclusions
- **Google "Results about you"** (`https://myactivity.google.com/results-about-you`, updated Feb 2026 to cover government ID numbers and non-consensual explicit imagery alongside phone numbers, home addresses, and email addresses):
  - Register legal name, nicknames, former addresses, emails, and phone numbers; enable monitoring alerts; submit removal requests for exposed third-party listings.
  - Note: Google will not remove pages you control directly, nor official government, court, or public-interest news content.
- **Google Refresh Outdated Content:** After a hosting site deletes or edits a page, submit the URL to clear the stale search snippet.
- **Wayback Machine exclusions:** Email `info@archive.org` with exact archived URLs, dates of ownership/control (uploading a temporary verification file like `wayback-exclusion-request.txt` is typically fastest for owned domains), or a clear doxing/safety justification for third-party pages exposing sensitive contact details. Exclusions hide pages from public view on a case-by-case basis.

### 2. Commercial Facial Recognition Opt-Outs
Submit separate free opt-out requests to each major biometric engine (screenshot source URLs first so you can also pursue source-site takedowns):

| Face Search Engine | Opt-Out Requirements (2026) | Typical Turnaround | Notes & Rejection Fixes |
| :--- | :--- | :--- | :--- |
| **FaceCheck.ID** | Search yourself, select matches, verify via automated selfie (or redacted ID) | **Instant** (selfie) / **1–5 business days** (manual ID) | Fastest win; selected photos hide immediately pending review. |
| **Lenso.ai** | Country, name, email, phone, short reason, and one clear single-person photo via main Opt-Out form | Not stated | Broad opt-out blocks future re-indexing; use separate DSA/DMCA form for a single URL. |
| **Protevio** | Clear front-facing photo + government ID with only face and name visible (redact everything else) | **~48 hours** | Covers all matching facial data; states uploaded ID/photo deleted after processing. |
| **PimEyes** | Clear, recent (<2 years old) front-facing photo (one form per angle) + redacted ID showing name & photo + email | **2–6 weeks** | Free form suffices (paid PROtect plan is only for source-site takedowns). Keep ID name/face legible; cite applicable privacy law where eligible (e.g., GDPR Art. 17 / CCPA; discretionary elsewhere). |

### 3. Breach Lookup Portals & Commercial Data Brokers
- **Breach lookup opt-outs** (removes one-click visibility for casual doxers, though it cannot erase underground copies):
  - **HIBP:** `https://haveibeenpwned.com/OptOut`
  - **DeHashed:** Submit removal via a dedicated burner account
  - **LeakCheck:** `removal@leakcheck.net`
  - **Intelligence X:** `https://intelx.io/abuse`
  - **Hudson Rock:** `hello@hudsonrock.com`
  - **BreachDirectory:** `https://breachdirectory.org/deletemydata`
  - **Leak-Lookup** & **LeakPeek**
- **People-search data brokers:** Work through free direct opt-out links via the **IntelTechniques Data Removal Workbook** (`https://inteltechniques.com/workbook`) and **Privacy Guides**, prioritizing upstream aggregators (Intelius, BeenVerified, Spokeo, Whitepages, ClustrMaps, Acxiom, Epsilon, ContactOut).
- **Regional Note — Australian Privacy Act (`APP 12 & 13`):** For APP-covered Australian businesses, email their privacy officer citing Australian Privacy Principles 12 and 13 to request access, correction, and deletion where ongoing retention is unnecessary.

### 4. GitHub Email Privacy & File Metadata Scrubbing
- **GitHub settings:** Under *Settings → Emails*, enable both **"Keep my email addresses private"** and **"Block command line pushes that expose my email"**, then configure Git globally:
  ```bash
  git config --global user.email "<ID>+<username>@users.noreply.github.com"
  ```
- **Rewrite exposed commit emails** in existing public repositories using `docker compose exec -T osint git filter-repo --mailmap .mailmap` and force-push; enable GitHub's free **Push Protection** on public repos and add **Gitleaks** as a local pre-commit hook.
- **Photos & documents going forward:** Disable smartphone camera location services and strip metadata locally inside the container using **`mat2`** (`docker compose exec -T osint mat2 /workspace/private/<file>`) or **ExifCleaner** before uploading.

---

## Tier 3 — Statutory Public Registry Suppression (Regional Guide: Australia & Queensland)

Formal statutory suppressions generally require demonstrating a **genuine risk to personal or family safety** (stalking, harassment, domestic violence, or high-risk employment)—general privacy preference is rarely approved. Execute no-threshold fixes first, then the chained statutory sequence if you qualify.

### A. No-Threshold Fixes (Available to Everyone)
1. **ASIC Business Names Register:** Replace any home address in *"address for service of documents"* with an Australia Post **PO Box** or your accountant's address.
2. **ASIC Companies Register (Pty Ltd):** Move the company's registered office (must be a physical Australian street address) to your accountant's premises or a commercial virtual office.
3. **Google Business Profile:** Configure as a **"Service Area Business"** with the street address hidden.
4. **`.au` Domains:** Replace personal contact emails with a role address (e.g., `domains@yourdomain.com.au`) and use a generic contact name like `Domain Manager`.
5. **Queensland Property Data Broker Suppression:** Submit a free suppression under the **Personal Identification Information in Property Data Code of Conduct** (`https://propertydatacodeofconduct.com.au/suppression-form`) with a Council Rates Notice to remove ownership name and service address from commercial property-data broker products.
6. **Historical Property Photos & Floorplans:** Lodge a support ticket with REA Group (`https://customer.realestate.com.au/contact-us/`) explicitly requesting removal of interior photos and floorplans across both `realestate.com.au` and `property.com.au` (street-facing exteriors usually remain).

### B. Safety-Risk Statutory Suppressions (Chained Sequence)
If facing documented personal or family safety risk, submit in this exact order because Step 1 approval accelerates downstream approvals:

1. **AEC Silent Elector Registration (`https://www.aec.gov.au`):**
   - Submit with a witnessed **Commonwealth Statutory Declaration** (state declarations are not accepted; myGov Digital Identity can be used).
   - Masks your address from the roll within ~7 days; the **AEC approval letter** serves as primary evidence for ASIC and the ABR.
2. **ASIC Director & Business Name Suppression:**
   - Email **ASIC Form 379** to `suppression@asic.gov.au` with your AEC approval letter and a physical Australian alternative address to suppress your residential address across both current and **historically lodged** company documents (non-enrolled applicants also require **Form 378**, a ~$52 fee, and a statutory declaration).
   - **Critical caveat:** Never lodge a routine **Form 484** afterward, or your residential address can reappear publicly.
   - Lodge a separate request (`customer.support@asic.gov.au`) to suppress details on the Business Names Register.
3. **ABR Non-Disclosure Request (ATO `NAT 75641`):**
   - Mail the ATO *"Request for non-disclosure of ABN details"* cover sheet with supporting evidence (AEC letter, police report, court order, or statutory declaration) to hide legal name, trading name, business name, and postcode from ABN Lookup (~20 business days).
4. **Queensland Valuer-General Suppression Direction (Form 63):**
   - Apply online under the *Land Valuation Act 2010* with a witnessed statutory declaration and supporting evidence.
   - Removes your name and address from public land valuation rolls, Titles Registry name searches, and council public land records for **5 years** (renewable prior to expiry; does not apply to company-owned properties and cannot suppress sale prices).
