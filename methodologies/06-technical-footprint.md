# 06 — Technical Footprint: Git, Domains, DNS & Home Networks

**Objective:** Audit developer, domain, web infrastructure, cloud storage, and home-network exposure—often the richest source of unredacted emails, historical addresses, and cross-site pivot IDs.

**Seed Inputs (`PII/ME.md`):** Owned/legacy domains, Git/code handles, emails, project names, home public IP (local check only), home Wi-Fi SSID (local check only).

**Mode:** Bundled OSINT Docker container (`docker compose exec -T osint ...` for `git`, `dig`, `whois`, `curl`, `jq`, `trufflehog`, `gitleaks`) + passive web lookups.

**Output Target:** `discovery/YYYY-MM-DD-06-technical-footprint.md` (gitignored)

---

## 1. Git & Public Code Repository Exposure

### Commit Author Email Leakage
Every Git commit embeds an author name and email in history—even when GitHub profile emails are hidden. Attackers can extract them by cloning repos (`git log`), querying `/repos/<user>/<repo>/commits`, or appending `.patch` to any GitHub commit URL (`https://github.com/<user>/<repo>/commit/<hash>.patch`).

> [!NOTE]
> Checking only GitHub's `/users/<handle>/events/public` endpoint frequently returns zero commits for quieter accounts and creates a false sense of security. Always inspect actual repository commits (via `scripts/run_discovery.py --modules github` or local `git log` on cloned repos) and pay special attention to `homelab`, `dotfiles`, `infra`, or domain-named repositories.

Audit your own cloned repositories locally:

```bash
# List unique author/committer name + email pairs across repo history
git log --all --format='%an <%ae> | %cn <%ce>' | sort -u
```

### Secret & Credential Scanning
Deleting a secret in a later commit or force-pushing does **not** erase it from GitHub—deleted commits can remain accessible via the GitHub Events API, dangling commit hashes, and Cross Fork Object References (CFORs).

Run two complementary scanners locally:

```bash
# TruffleHog: detects 800+ secret types and verifies live credentials
# (targets machine secrets, not general PII like street addresses)
docker compose exec -T osint trufflehog git https://github.com/<user>/<repo> --results=verified

# Optional: inspect deleted/dangling commits on GitHub
docker compose exec -T osint trufflehog github --repo=https://github.com/<user>/<repo> --object-discovery

# Gitleaks: fast regex + entropy scan across full git history (clone target into discovery/ or private/)
docker compose exec -T osint gitleaks detect --source /workspace/private/<repo> --verbose
```

> [!WARNING]
> If either tool finds a **live** API key, token, or private key, revoke and rotate it at the provider **immediately** before rewriting Git history (see Tier 1 in [remediation/triage-and-remediation.md](../remediation/triage-and-remediation.md)).

---

## 2. Domains, RDAP, Historical WHOIS & Infrastructure Pivoting

### Current Registration (RDAP / WHOIS)
- **Global gTLDs (`.com`, `.net`, `.org`):** Under ICANN's Registration Data Policy (effective August 2025), **RDAP** is the primary protocol and personal registrant data is redacted where privacy laws apply. Still verify live output:
  ```bash
  docker compose exec -T osint whois yourdomain.com
  ```
- **Regional Note — Australian `.au` Domains:**
  - **WHOIS privacy proxy services are prohibited** under auDA policy.
  - While auDA's WHOIS policy withholds street addresses and phone numbers and gates contact emails behind a web CAPTCHA, the **registrant name, ABN/ACN, and contact name remain public**.
  - Following auDA's June 2026 disclosure that government ID numbers had appeared in some public WHOIS queries, manually query every owned `.au` domain on auDA's public WHOIS tool to verify that no personal ID number or personal inbox is exposed.

### Historical WHOIS Archives
Pre-2018 historical WHOIS records frequently retain legacy unredacted home addresses, phone numbers, and personal emails even when current WHOIS is private. Check owned and legacy domains across:
- **SecurityTrails** (`https://securitytrails.com`)
- **DomainTools** (`https://whois.domaintools.com`)
- **ViewDNS.info** (`https://viewdns.info`)
- **WhoisXML** (`https://whoisxmlapi.com`)

### DNS, Subdomains & TLS Certificate Transparency
```bash
# DNS records (TXT/SPF/DMARC/CAA — TXT often reveals mail & SaaS providers; missing DMARC weakens anti-spoofing)
docker compose exec -T osint dig +noall +answer yourdomain.com A AAAA MX TXT NS SOA CAA
docker compose exec -T osint dig +noall +answer _dmarc.yourdomain.com TXT

# Certificate Transparency logs (surfaces forgotten subdomains; use retries + polite User-Agent as crt.sh often 502s)
docker compose exec -T osint sh -c 'curl -fsSL --retry 3 --retry-delay 3 --max-time 30 -A "self-osint-audit/1.0" "https://crt.sh/?q=%25.yourdomain.com&output=json" | jq -r ".[].name_value" | sort -u'
```

> [!NOTE]
> Static sites and SPAs often return HTTP `200` with homepage HTML for missing paths like `/robots.txt` (soft 404). Verify `Content-Type` and response size/hash rather than trusting status codes alone—`scripts/run_discovery.py` checks this automatically.

### Website Source & Cross-Site Analytics Pivoting
- Inspect raw HTML source, comments, `robots.txt`, `sitemap.xml`, RSS/Atom feeds, and HTTP response headers (`curl -sI https://yourdomain.com`).
- Extract tracking IDs (**Google Analytics `G-` / `UA-`**, **Tag Manager `GTM-`**, **AdSense `pub-`**) and check **PublicWWW** or **URLScan** to see if shared tracking codes link supposedly separate personal and pseudonymous websites.

---

## 3. Home Network, Cloud Buckets & Wi-Fi Geolocation

1. **Exposed Home Services:** Check your current home public IP on **Shodan** (`https://shodan.io`) and **Censys** (`https://search.censys.io`) to verify no router admin panels, NAS portals, cameras, or open remote-access ports are exposed.
2. **Public Cloud Storage:** Search your handles and project names on **GrayhatWarfare** (`https://buckets.grayhatwarfare.com`) to confirm no S3/GCS/Azure buckets are publicly readable.
3. **Wi-Fi SSID Geolocation:** Commercial and crowd-sourced wardriving databases map Wi-Fi SSIDs and BSSIDs to physical coordinates (queried by tools like GHunt's geolocate module).
   - Never use personally identifying SSIDs (e.g., surname or street number).
   - Append `_nomap` to your home Wi-Fi SSID (recognized as an opt-out suffix by Google, Microsoft, Apple, and major geolocation databases).
