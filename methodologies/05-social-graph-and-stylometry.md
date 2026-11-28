# 05 — Social Graph Leakage, Third-Party Oversharing & Stylometry

**Objective:** Identify exposure generated indirectly by friends, family, employers, organizations, contact-book uploads, and writing-style fingerprints—even when your own privacy settings are locked down.

**Seed Inputs (`PII/ME.md`):** Confirmed public profiles, real-name writing samples, pseudonymous accounts (if auditing anonymity).

**Mode:** Passive manual review in a sterile browser.

**Output Target:** `discovery/YYYY-MM-DD-05-social-graph.md` (gitignored)

> [!CAUTION]
> **No third-party profiling:** Per `AGENTS.md`, never investigate, profile, or record PII about family members, friends, or colleagues. Log only the *exposure category* and the *link back to the authorized subject* (e.g., *"public photo tags confirm subject's city and employer"*).

---

## 1. Associate & Engagement Leakage

Even when friends/followers lists are hidden, public interactions leak your close social circle:
- Review likes, comments, and tags across your last 6–10 public photos or posts on major networks.
- Check whether public comments or tagged photos from associates indirectly confirm your city, workplace, family relationships, or travel dates.
- Check employer "Team / About Us" pages, GitHub organizations, open-source commit co-authors, conference speaker bios, and podcast/interview descriptions for personal details you wouldn't publish yourself.

---

## 2. Family, Community & Directory Mentions

Search passively (without profiling relatives) for public records where third parties mention you:
- Sports club rosters, race/event results, school/university alumni lists, charity donor lists
- Wedding registries, event photo albums, genealogy trees, and published notices/obituaries that expose birth years, hometowns, or family structure

---

## 3. Shadow Profiles & Contact-Book Inference

When friends or colleagues grant mobile apps access to their device address books, platforms build **shadow profiles** associating your phone number, email address, and social circle—even if you never created an account or deleted it.
- Check "People You May Know" / contact-discovery settings across any remaining social or messaging accounts.
- Assess which phone numbers and email addresses are distributed widely in personal contacts versus compartmentalized for high-security accounts (see [remediation/hardening-and-cadence.md](../remediation/hardening-and-cadence.md)).

---

## 4. Stylometry & Behavioral Fingerprinting (For Pseudonymous Accounts)

If you maintain pseudonymous accounts alongside writing published under your real name, compare both for non-identifier links:
- **Distinctive phrasing & vocabulary:** Catchphrases, uncommon idioms, technical jargon combinations
- **Regional spelling & formatting:** Spelling conventions (e.g., Australian/UK vs. US), date formats, currency symbols, punctuation spacing (em-dashes, ellipses, double spaces)
- **Temporal patterns:** Posting-hour clusters that reveal timezone, work hours, and sleep schedule
- **Topic & biography overlap:** Mentioning the same niche hobbies, career milestones, hardware setups, or local events across both personas

---

## 5. Social-Engineering / Security-Question Fodder

Inventory any publicly discoverable facts commonly abused in account recovery or spear-phishing:
- Hometown, high school / university, graduation years
- Birthdate / birth year, pet names, hobbies, vehicle details
- Employer history, job titles, and public reporting lines
