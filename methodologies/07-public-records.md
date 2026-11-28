# 07 — Public Records, Data Brokers & Statutory Registries

**Objective:** Audit commercial people-search aggregators and statutory government/property/court registries that link legal names directly to physical addresses, dates of birth, business entities, and legal proceedings.

**Seed Inputs (`PII/ME.md`):** Legal name (and former names), current/past addresses, phone numbers, emails, business names, company/tax identifiers.

**Mode:** Sterile browser (VPN enabled). Confirm before spending money on paid registry checks.

**Output Target:** `discovery/YYYY-MM-DD-07-public-records.md` (gitignored)

---

## 1. Global & US-Focused Commercial Data Brokers

Even non-US residents frequently appear on US people-search aggregators via LinkedIn scrapes, international e-commerce, travel records, or breach ingestion. Check major upstream brokers first:

- **Spokeo** (`spokeo.com`)
- **BeenVerified** (`beenverified.com`)
- **Intelius** (`intelius.com`)
- **Whitepages** (`whitepages.com`)
- **ClustrMaps** (`clustrmaps.com`)
- **Acxiom** / **Epsilon** / **ContactOut**

> [!NOTE]
> **Subscription caveat for non-US residents:** Many commercial data-broker removal subscriptions focus heavily on US sites and do not cover local directories or statutory registries in other jurisdictions. Audit where you actually appear before paying for an automated removal service.

---

## 2. Regional Guide: Australia & Queensland

*Contributions for additional regions (US states, UK, EU, Canada, NZ, etc.) are welcome in this file or companion regional modules.*

In Australia—and Queensland specifically—the highest-impact physical doxing risks typically sit in statutory government registries and local commercial scrapers rather than US people-search sites. Audit each source below against your seed inventory:

| Exposure Source (AU / QLD) | What Anyone Can Find & Access Rules (2026) | Key Privacy Caveat / Trap |
| :--- | :--- | :--- |
| **ABN Lookup** (`abr.business.gov.au`) | Sole trader's **full legal name**, 11-digit ABN, entity type, business/trading names, registration dates, and postcode. | Free and indexed by Google; links legal name directly to business names and ASIC records. |
| **ASIC Business Names Register** | Business name holder, registration status, and **address for service of documents**. | Using a home address as the service address exposes it publicly; ASIC allows a PO Box or accountant's address here. |
| **ASIC Companies Register (Pty Ltd)** | Company registered office (must be a physical street address, not a PO Box), officeholder names, and dates of birth. **Update (Feb 2026):** ASIC removed directors' residential addresses from newly purchased ASIC website extracts. | **Major gap:** Residential addresses may still appear on **historically lodged documents** and extracts bought via **third-party information brokers**. Names and DOBs remain public. |
| **Australian Electoral Roll (AEC)** | Full name and enrolled residential address are open to public inspection at AEC offices. | Inspectable unless approved as a **Silent Elector** based on personal or family safety risk. |
| **Titles Queensland (OTIS)** | Paid online searches disclose current registered owner(s), mortgages, easements, caveats, and leases (statutory fees excl. GST, indexed annually each 1 July: ~$25.71 current title, ~$37.88 historical post-1994, ~$27.56 survey plan, ~$50.16 dealing instrument). | Anyone paying the title fee can verify ownership of a Queensland address or run broker name searches unless suppressed. |
| **QLD Valuer-General & Property Portals** | Valuation rolls license ownership data to commercial property-data brokers; portals (`realestate.com.au`, `property.com.au`) retain historical interior photos and floorplans. | Interior photos/floorplans expose home layouts and entry points; sale prices cannot be suppressed under the *Land Valuation Act 2010*. |
| **Court & Tribunal Records (AustLII, QCAT, Daily Law Lists)** | Published decisions on **AustLII** and Supreme Court Library QLD (including QCAT); **QLD Courts Daily Law Lists** publish Supreme, District, and Magistrates appearances daily. | Third-party commercial scrapers (e.g., `dailycourtlist.com.au`, `court-data-australia`) archive QLD daily court lists back to November 2012—searchable by full name even for minor or dismissed matters. |

---

## 3. Remediation Pointer

See **Tier 2** (data brokers & APP 12/13 requests) and **Tier 3** (no-threshold AU/QLD fixes + safety-risk statutory suppression chain) in [remediation/triage-and-remediation.md](../remediation/triage-and-remediation.md).
