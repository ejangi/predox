# 02 — Account Enumeration (Usernames, Emails & Phone Numbers)

**Objective:** Discover public and hidden accounts linked to known handles, email addresses, and phone numbers—and test whether an adversary can hop between personas.

**Seed Inputs (`PII/ME.md`):** Known handles and variants, current and legacy emails, phone numbers (local and E.164).

**Mode:** Bundled OSINT Docker container (`docker compose exec -T osint ...`, VPN/proxy enabled); selective passive web tools.

**Output Target:** `discovery/YYYY-MM-DD-02-accounts.md` (plus raw CSV/HTML outputs in `discovery/`)

---

## 1. Username Enumeration (Two-Stage Workflow)

Automated username tools face a high false-positive floor: many sites return identical HTTP status codes ("soft 404s") whether an account exists or not (~24.5% of checked sites in WhatsMyName analyses, contributing to ~12% random-string noise). Run low-noise checks first, then escalate locally:

### Step A — Low-Noise Baseline (`WhatsMyName`)
- Use `https://whatsmyname.app` (backed by the community-maintained `wmn-data.json`, which checks both HTTP status codes and page text markers across ~690–720 public profile sites).
- Export or log confirmed matches and verify each manually.

### Step B — Containerized CLI Escalation (`Sherlock` & `Maigret`)
Run inside the bundled Docker container so your handle list isn't sent to third-party aggregator portals and tool caches stay ephemeral:

```bash
# Fast scriptable sweep; {?} tests _, -, and . separator variants automatically
docker compose exec -T osint sherlock "your_handle" --print-found --csv --timeout 10 --folderoutput /workspace/discovery/

# Deeper sweep with --no-recursion (RECOMMENDED default to prevent spidering into unrelated users/spam)
docker compose exec -T osint maigret "your_handle" --no-recursion --top-sites 200 --timeout 10 --no-color --json simple --folderoutput /workspace/discovery/

# Filter by category before running full database (-a)
docker compose exec -T osint maigret "your_handle" --no-recursion --tags coding,gaming --html --folderoutput /workspace/discovery/
```

> [!WARNING]
> **Recursive extraction trap:** By default without `--no-recursion`, Maigret parses found profiles for secondary usernames and recursively spiders them—frequently exploding into unrelated 2-letter handles or scraped spam text. Keep `--no-recursion` enabled by default, and only run a targeted follow-up on secondary handles you manually verify.
>
> **Post-processing tip:** Cross-correlate Sherlock and Maigret outputs with `docker compose exec -T osint python3 /workspace/scripts/postprocess.py --dir /workspace/discovery/<YYYY-MM-DD>` to separate confirmed/multi-tool hits from HTTP `403`/`202` and soft-404 false positives.

---

## 2. Email Registration Enumeration

Username sweeps miss sites that hide profiles behind logins or numeric IDs.

### Provider Alias & Sister-Domain Expansion
Third-party sites, breach databases, and Gravatar index emails as literal strings, even when providers share or group domains. `scripts/run_discovery.py` expands these automatically from `PII/ME.md` (run `--dry-run` to preview the full list for manual HIBP/DeHashed checks too):

| Tier | Provider / Rule | Expanded Variants | Attribution Note |
| :--- | :--- | :--- | :--- |
| **Exclusive alias** | **Google / Gmail** | `gmail.com` ↔ `googlemail.com`, plus dot-stripping & `+tag` stripping (`john.doe+shop@gmail.com` → `johndoe@gmail.com`) | Same mailbox guaranteed by Google |
| **Exclusive alias** | **Proton** | `protonmail.com` ↔ `proton.me` ↔ `pm.me` ↔ `protonmail.ch` | Reserved within the same Proton account |
| **Exclusive alias** | **Apple iCloud** | `icloud.com` ↔ `me.com` ↔ `mac.com` | Reserved within the same Apple ID |
| **Sister domain** | **Microsoft** | `live.com` ↔ `hotmail.com` ↔ `outlook.com` ↔ `msn.com` | Same ecosystem, **not automatically routed** — verify ownership before attributing (use `--email-aliases strict` on common names) |
| **Sister domain** | **Yahoo** | `yahoo.com` ↔ `ymail.com` ↔ `rocketmail.com` | Separate registrations possible — verify ownership before attributing |

### Containerized CLI — `Holehe`
Queries sign-up and forgotten-password endpoints across 120+ sites without sending user alerts or triggering password resets:

```bash
docker compose exec -T osint holehe --only-used --no-color -NP "email@domain.com"
```

> [!NOTE]
> Ignore Holehe's trailing legend line (`[+] Email used, [-] Email not used, [x] Rate limit`) when parsing `[+]` output lines; `scripts/postprocess.py` filters this automatically. Also check **Gravatar** (`https://gravatar.com/<md5(lowercase_email)>.json`) across all seed emails—multiple emails resolving to the same Gravatar profile create an immediate cross-account pivot.

Pay close attention to:
- Forgotten legacy accounts still holding old bios, avatars, or addresses.
- Partially masked recovery hints (e.g., `j*****@g****.com` or final two digits of an old mobile number) that reveal outdated recovery vectors or secondary addresses.

### Optional Web Lookup — `Epieos`
- `https://epieos.com` checks live public platform signals rather than breach dumps (free tier covers ~10 networks; paid tiers expand coverage; note thinner phone coverage outside the US).

---

## 3. Google Ecosystem Audit (`GHunt`)

If any seed email is a Gmail or Google Workspace account, run **GHunt** locally (check PyPI for current releases, e.g., `v2.3.4+`, as Google periodically changes internal endpoints and breaks older builds).

Starting from an email address, **Gaia ID** (Google's persistent cross-service user ID), or shared Drive/Maps link, check what Google exposes publicly:
- Profile photo and last profile edit timestamp
- Active Google services
- Google Drive file ownership metadata
- Public Google Calendar events
- **Google Maps reviews and uploaded photos** — a major doxing vector, as plotting reviews of local cafes, parks, and mechanics routinely pinpoints home suburb and travel patterns.

---

## 4. Phone Number Registration & Messenger Exposure

1. **Containerized CLI — `Ignorant`:** Test where a phone number is registered across supported platforms:
   ```bash
   docker compose exec -T osint ignorant <country_code> <local_number_without_leading_zero>
   ```
2. **Messenger privacy check (manual, from a sterile/secondary account):**
   - Check whether adding your phone number on **WhatsApp**, **Telegram**, or **Signal** reveals your real name, username, bio, or profile photo to strangers.

---

## 5. Pivot & Follow-Up

- Apply the **3-signal attribution rubric** ([00-opsec-and-analysis.md](00-opsec-and-analysis.md)) before claiming any handle hit belongs to the subject.
- Feed discovered secondary emails/handles back into `PII/ME.md`, [01 — Search Dorking](01-search-dorking-and-archives.md), and [03 — Breaches & Infostealer Logs](03-breaches-and-stealer-logs.md).
