# Proactive Hardening, Compartmentalization & Ongoing Maintenance

Scrubbing leaks only cleans up yesterday's exposure. Durable defense relies on **identity compartmentalization**—structuring accounts into isolated cells so a breach, broker scrape, or social slip in one tier cannot pivot into another.

---

## 1. Identity Compartmentalization & Email Aliasing

Using one primary email across retailers, forums, newsletters, and banking ensures that a single minor breach exposes your core inbox everywhere.

> [!WARNING]
> **Do not rely on Gmail `+` addressing** (`name+shop@gmail.com`) as a privacy boundary: marketing networks and data brokers routinely normalize addresses by stripping dots and `+` tags to correlate profiles anyway.

Use an audited, open-source email aliasing service so every account gets a unique, toggleable forwarding address (making leaks immediately traceable to the exact vendor and killable in one click):

| Feature / Trade-Off | SimpleLogin (Proton-Backed) | addy.io (Formerly AnonAddy) |
| :--- | :--- | :--- |
| **Free Tier** | 10 shared-domain aliases, 1 mailbox, unlimited bandwidth, reply-from-alias included | Unlimited standard aliases (`@user.addy.io`), 10 shared-domain aliases, 1 recipient, 10 MB/month bandwidth cap, no free replies |
| **Paid Tier (2026)** | ~US$4/month (bundles Proton Pass vault, 2FA, dark web monitoring) | Lite: ~US$1/month billed yearly (custom domain, 5 recipients, 50 sends/day); Pro: ~US$4/month (20 custom domains, unlimited bandwidth) |
| **Privacy & Security** | Open source (Securitum audit); PGP encryption on paid; Swiss domicile | Open source (Securitum audit); PGP with subject-line hiding; strips email tracking pixels on paid; UK operator (EU servers) |
| **Cancellation Behavior** | Existing aliases keep forwarding/receiving (no new ones above free cap) | Custom domains, extra usernames, and >10 shared aliases deactivate (restorable within 90 days) |
| **OPSEC Caution** | Never use a custom domain containing your legal name on anonymous tiers | Never use `@yourname.addy.io` for anonymous accounts—anyone can trivially link aliases sharing that subdomain |

### Companion Hygiene Controls
- Unique password-manager credentials for every site + app/hardware 2FA (no SMS fallback where avoidable)
- Non-reused handles free of birth years, initials, or real-life nicknames
- Reset/disable mobile advertising IDs and restrict app location permissions to *While Using* or *Never*
- Append `_nomap` to your home Wi-Fi SSID (and avoid personally identifying SSIDs)

---

## 2. Recurring Maintenance Cadence (Every 3–6 Months)

Data brokers re-scrape public records and facial recognition crawlers index new photos continuously, so one-time cleanups decay. Schedule a 30-minute recurring audit every **3 to 6 months**:

- [ ] Review automated alerts from **Google "Results about you"**, **HIBP Notify Me**, and **Hudson Rock**.
- [ ] Run a sterile-browser search of `"First Last"` + city/region and re-check **PimEyes**, **FaceCheck.ID**, and **Lenso.ai** for newly crawled photos.
- [ ] Re-verify major people-search brokers where you previously opted out (listings often reappear after 3–6 months).
- [ ] Pull free quarterly credit reports (e.g., **Equifax** and **Experian** in Australia) and audit connected third-party app permissions across Google, Apple, GitHub, and social accounts.
- [ ] Spot-check new public Git repositories (`git log` author emails, TruffleHog/Gitleaks) and owned domain DNS/WHOIS records.

---

## 3. Incident Response & Legal Escalation (Regional Guide: Australia)

*Contributions documenting incident-response and legal escalation paths for other jurisdictions (US, UK, EU, Canada, NZ, etc.) are welcome.*

If an audit uncovers **active doxing, extortion, or impersonation** rather than passive historical exposure, Australia provides criminal, civil, and regulatory enforcement routes:

- **Federal anti-doxxing offences** (*Privacy and Other Legislation Amendment Act 2024*, Criminal Code ss 474.17C and 474.17D, in force since Dec 2024): Criminalizes using a carriage service to publish or distribute personal data in a menacing or harassing manner (up to 6 years' imprisonment for individual doxing under s 474.17C; up to 7 years' aggravated penalty under s 474.17D). Small-business and journalism Privacy Act exemptions do not shield offenders.
- **Statutory tort for serious invasions of privacy** (in force since June 2025): Civil right of action for intentional or reckless intrusions into seclusion or misuse of personal information (including remedies for emotional distress; strict limitation periods apply—typically 1 year from discovery or 3 years from the breach).

### Escalation Pathways
- **Immediate physical danger:** Call **Triple Zero (000)**.
- **Active doxing, adult cyber abuse, or intimate-image extortion:**
  1. Capture unedited screenshots, full profile URLs, and usernames **before** blocking the perpetrator.
  2. Report to the hosting platform first to obtain a report reference number.
  3. Escalate immediately to the **eSafety Commissioner** (`https://www.esafety.gov.au`) under the Adult Cyber Abuse or Image-Based Abuse schemes (carries statutory takedown powers).
- **Identity theft, cybercrime, or breach recovery:**
  - Lodge a report via **ReportCyber** (`https://www.cyber.gov.au`) and state police to get an official event number (helpful for extending credit bans and statutory suppression applications).
  - Contact **IDCARE** (`1800 595 160` / `https://www.idcare.org`), Australia's free national identity and cyber support service.
- **Unresolved business privacy refusals:** Escalate complaints regarding an APP-covered organization's refusal to correct or delete personal information to the **Office of the Australian Information Commissioner (OAIC)** (`https://www.oaic.gov.au`).
