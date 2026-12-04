# 03 — Data Breaches, Combolists & Infostealer Logs

**Objective:** Identify compromised accounts, leaked PII fields (addresses, phone numbers, DOBs, IPs), credential-reuse exposure, and active infostealer malware infections across all owned emails, handles, and domains.

**Seed Inputs (`PII/ME.md`):** Current and legacy emails, personal domains, primary handles, phone numbers.

**Mode:** Reputable breach-notification and threat-intelligence indexes only.

**Output Target:** `discovery/YYYY-MM-DD-03-breaches.md` (gitignored — never store plaintext leaked passwords even in `discovery/`)

---

## 1. Strict Legal & Safety Boundary: "Check ≠ Download ≠ Use"

- **Allowed:** Querying reputable breach-notification indexes to see whether your own identifiers appear and *which data classes* were exposed.
- **Prohibited:** Downloading raw stolen breach archives or stealer dumps from underground forums (exposes your machine to malware and creates legal liability from possessing stolen third-party PII), or testing discovered credentials against any account.

---

## 2. Understanding Leak Types & Severity

| Leak Type | What It Contains | Primary Risk |
| :--- | :--- | :--- |
| **Server data breach** | Single company's stolen DB (emails, usernames, password hashes, sometimes addresses/phones/DOB) | PII aggregation, targeted phishing, offline hash cracking |
| **Combolist** | Aggregated `email:password` pairs across many breaches | Automated credential stuffing across banking, email, and social accounts |
| **Paste-site leak** | Targeted samples or doxes posted to text-sharing sites | Direct doxing / active targeting |
| **Infostealer malware log** | Harvested directly from an infected device (e.g., RedLine, Lumma, Raccoon) — plaintext browser passwords, autofill, device fingerprints, and **live session cookies/tokens** | **Critical:** Account takeover that bypasses MFA completely |

---

## 3. Recommended Breach & Stealer-Log Stack (2026 Update)

> [!NOTE]
> Google discontinued its **Dark Web Report** monitoring tool in early 2026. Rely on dedicated breach and stealer-log indexes instead.

| Service | Primary Audit Scope | Access Model & Practical Notes |
| :--- | :--- | :--- |
| **Have I Been Pwned** (`https://haveibeenpwned.com`) | Server breaches, compromised password hashes (k-anonymity), and **stealer-log lookups** | Free for personal emails + Notify Me alerts; never shows plaintext passwords. Verify email ownership to inspect "sensitive" breaches hidden from public queries. |
| **Hudson Rock** (`https://hudsonrock.com`) | Infostealer malware infections tied to emails, usernames, or domains | Free lookups; free account monitors up to 3 emails, 3 domains, and 3 usernames; deeper logs are paid. |
| **DeHashed** (`https://dehashed.com`) | Cross-breach lookups by email, username, name, phone, IP, or password hash | Limited free search; paid queries/subscriptions. Useful for seeing what casual doxers can pull quickly. |
| **Intelligence X** (`https://intelx.io`) | Leaks, paste dumps, WHOIS, Tor/I2P, and historical deleted records | Free tier heavily redacted; useful primarily as an indicator of presence in pastes/archives. |

---

## 4. Audit Checklist

1. Query **every** current and legacy email address — including automatically expanded provider aliases (`gmail.com`/`googlemail.com`, `protonmail.com`/`proton.me`/`pm.me`, `icloud.com`/`me.com`/`mac.com`) and sister domains (`live.com`/`hotmail.com`/`outlook.com`/`msn.com`, `yahoo.com`/`ymail.com`/`rocketmail.com`) — on **HIBP**, **DeHashed**, and **Hudson Rock**. Run `docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --dry-run` to print the complete expanded email list from `PII/ME.md` (verify ownership on Microsoft/Yahoo sister-domain hits before attributing).
2. Query owned **domains** on HIBP Domain Search and Hudson Rock (catches leaked addresses like `admin@` or old aliases).
3. Record for each hit:
   - Service/breach name and breach date
   - Exposed data classes (e.g., email, password, phone, physical address, IP, DOB, session cookies)
   - Whether the breach is a **stealer log** (escalate immediately to Tier 1 containment)
4. Enable ongoing **HIBP Notify Me** and **Hudson Rock** monitoring alerts.

---

## 5. Escalation & Follow-Up

- **If any stealer log hit appears:** Stop passive auditing and jump straight to **Tier 1 Immediate Containment** in [remediation/triage-and-remediation.md](../remediation/triage-and-remediation.md) (clean/wipe device, rotate credentials from a clean machine, revoke all active sessions).
- **For historical exposure on lookup portals:** Log every index holding your identifiers for opt-out processing in Tier 2 remediation.
