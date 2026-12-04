#!/usr/bin/env python3
"""
Offline Post-Processor for Self-OSINT Discovery Outputs

Reads raw discovery artifacts from /workspace/discovery/<run-dir>/ (no network calls),
normalizes and cross-correlates Sherlock, Maigret, Holehe, Gravatar, Domain/DNS/WHOIS,
GitHub, and Hudson Rock outputs, filters common false-positive patterns, highlights
pivot chains and newly discovered seed identifiers, and writes:
  - <run-dir>/summary.md   (human/agent triage report, gitignored)
  - <run-dir>/summary.json (normalized structured snapshot for diffing over time)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


# Import seed parser if available
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
try:
    from run_discovery import expand_email_aliases, parse_pii_me
except Exception:
    expand_email_aliases = None
    parse_pii_me = None


def norm_site(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", name.lower())


def parse_domain_artifacts(run_dir: Path) -> list[dict[str, Any]]:
    d_dir = run_dir / "domain"
    if not d_dir.exists():
        return []

    results: list[dict[str, Any]] = []
    # Support both prefixed (<domain>-dns.txt) and unprefixed (dns.txt) layouts
    dns_files = sorted(d_dir.glob("*-dns.txt")) or ([d_dir / "dns.txt"] if (d_dir / "dns.txt").exists() else [])

    for dns_path in dns_files:
        prefix = dns_path.name[: -len("-dns.txt")] if dns_path.name.endswith("-dns.txt") else ""
        dns_text = dns_path.read_text(encoding="utf-8", errors="replace")

        def p(suffix: str) -> Path:
            return d_dir / (f"{prefix}-{suffix}" if prefix else suffix)

        # Infer domain name from DNS file if unprefixed
        domain_name = prefix
        if not domain_name:
            m = re.search(r"---\s+A\s+([^\s-]+)\s+---", dns_text)
            domain_name = m.group(1) if m else "unknown-domain"

        # Parse DNS records & posture
        has_dmarc = bool(re.search(r"_dmarc\..*IN\s+TXT", dns_text))
        has_caa = bool(re.search(r"IN\s+CAA\s+", dns_text))
        txt_records = re.findall(r'IN\s+TXT\s+"([^"]+)"', dns_text)
        mx_records = re.findall(r"IN\s+MX\s+\d+\s+(\S+)", dns_text)
        ns_records = re.findall(r"IN\s+NS\s+(\S+)", dns_text)
        a_records = re.findall(r"IN\s+A\s+(\d+\.\d+\.\d+\.\d+)", dns_text)

        # Parse WHOIS privacy check
        whois_privacy = "unknown"
        whois_registrar = ""
        whois_path = p("whois.txt")
        if whois_path.exists():
            wt = whois_path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"redacted for privacy|withheld for privacy|privacy protect|whoisguard|domains by proxy", wt, re.I):
                whois_privacy = "redacted/privacy-enabled"
            else:
                whois_privacy = "check-manually (no standard privacy marker found)"
            rm = re.search(r"Registrar:\s*(.+)", wt)
            if rm:
                whois_registrar = rm.group(1).strip()

        # Parse homepage HTML for links, emails, tracking IDs, soft-404
        ext_links: list[str] = []
        html_emails: list[str] = []
        trackers: list[str] = []
        html_path = p("homepage.html")
        if html_path.exists():
            html = html_path.read_text(encoding="utf-8", errors="replace")
            ext_links = sorted(set(re.findall(r'href=["\'](https?://[^"\']+)["\']', html)))
            html_emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html)))
            trackers = sorted(set(re.findall(r"\b(?:G-[A-Z0-9]{6,}|UA-\d+-\d+|GTM-[A-Z0-9]+|pub-\d+)\b", html)))

        # Soft-404 check on robots.txt
        robots_soft_404 = False
        assets_meta = p("assets-meta.json")
        if assets_meta.exists():
            try:
                am = json.loads(assets_meta.read_text(encoding="utf-8"))
                robots_soft_404 = bool((am.get("robots.txt") or {}).get("soft_404"))
            except Exception:
                pass
        elif p("robots.txt").exists() and html_path.exists():
            robots_soft_404 = p("robots.txt").stat().st_size == html_path.stat().st_size

        # crt.sh subdomains
        subdomains: list[str] = []
        crt_status = "ok"
        sub_path = p("crtsh-subdomains.txt")
        if sub_path.exists() and sub_path.stat().st_size > 0:
            subdomains = [s.strip() for s in sub_path.read_text(encoding="utf-8").splitlines() if s.strip()]
        else:
            err_path = p("crtsh.err")
            crt_status = err_path.read_text(encoding="utf-8").strip() if err_path.exists() and err_path.stat().st_size > 0 else "not-collected-or-unavailable"

        # Wayback CDX
        wayback_count = 0
        wayback_status = "ok"
        wb_path = p("wayback-cdx.json")
        if wb_path.exists() and wb_path.stat().st_size > 2:
            try:
                wb = json.loads(wb_path.read_text(encoding="utf-8"))
                wayback_count = max(0, len(wb) - 1) if isinstance(wb, list) else 0
            except Exception as e:
                wayback_status = f"parse-error: {e}"
        else:
            err_path = p("wayback.err")
            wayback_status = err_path.read_text(encoding="utf-8").strip() if err_path.exists() and err_path.stat().st_size > 0 else "not-collected-or-unavailable"

        results.append(
            {
                "domain": domain_name,
                "a_records": a_records,
                "ns_records": ns_records,
                "mx_records": mx_records,
                "txt_records": txt_records,
                "has_dmarc": has_dmarc,
                "has_caa": has_caa,
                "whois_registrar": whois_registrar,
                "whois_privacy": whois_privacy,
                "html_emails": html_emails,
                "trackers": trackers,
                "external_links": ext_links,
                "robots_soft_404": robots_soft_404,
                "crtsh_subdomains": subdomains,
                "crtsh_status": crt_status,
                "wayback_url_count": wayback_count,
                "wayback_status": wayback_status,
            }
        )
    return results


def parse_gravatar_artifacts(run_dir: Path) -> dict[str, Any]:
    g_dir = run_dir / "gravatar"
    if not g_dir.exists():
        return {"profiles": [], "cross_email_pivots": [], "discovered_handles": []}

    profiles: list[dict[str, Any]] = []
    by_profile_url: dict[str, list[str]] = defaultdict(list)
    discovered_handles: set[str] = set()

    for jf in sorted(g_dir.glob("*.json")):
        if jf.name == "summary.json":
            continue
        txt = jf.read_text(encoding="utf-8", errors="replace").strip()
        if not txt.startswith("{"):
            continue
        try:
            data = json.loads(txt)
            entry = (data.get("entry") or [{}])[0]
        except Exception:
            continue
        email = jf.stem
        purl = entry.get("profileUrl") or ""
        uname = entry.get("preferredUsername") or ""
        if purl:
            by_profile_url[purl].append(email)
        if uname:
            discovered_handles.add(uname)
        profiles.append(
            {
                "email": email,
                "preferredUsername": uname,
                "displayName": entry.get("displayName"),
                "profileUrl": purl,
                "location": entry.get("currentLocation"),
            }
        )

    pivots = [
        {"profileUrl": purl, "linked_emails": sorted(ems)}
        for purl, ems in by_profile_url.items()
        if len(ems) > 1
    ]
    return {
        "profiles": profiles,
        "cross_email_pivots": pivots,
        "discovered_handles": sorted(discovered_handles),
    }


def parse_github_artifacts(run_dir: Path) -> list[dict[str, Any]]:
    gh_dir = run_dir / "github"
    if not gh_dir.exists():
        return []

    results: list[dict[str, Any]] = []
    high_opsec_keywords = ("homelab", "dotfile", "infra", "k8s", "ansible", "terraform", "config", "cv", "resume")

    for pf in sorted(gh_dir.glob("*-profile.json")):
        handle = pf.name[: -len("-profile.json")]
        try:
            prof = json.loads(pf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not prof.get("login"):
            continue

        repos_path = gh_dir / f"{handle}-repos.json"
        repos: list[dict[str, Any]] = []
        if repos_path.exists():
            try:
                loaded = json.loads(repos_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, list):
                    repos = loaded
            except Exception:
                pass

        flagged_repos: list[str] = []
        domain_like_repos: list[str] = []
        for r in repos:
            rname = str(r.get("name", ""))
            low = rname.lower()
            if any(k in low for k in high_opsec_keywords):
                flagged_repos.append(rname)
            if re.match(r"^[a-z0-9-]+\.(com|net|org|io|dev|au|com\.au|co|app)$", low):
                domain_like_repos.append(rname)

        commit_emails: dict[str, set[str]] = defaultdict(set)
        ca_path = gh_dir / f"{handle}-commit-authors.json"
        if ca_path.exists():
            try:
                for row in json.loads(ca_path.read_text(encoding="utf-8")):
                    key = f"{row.get('name', '')} <{row.get('email', '')}>"
                    commit_emails[key].add(row.get("repo", ""))
            except Exception:
                pass

        results.append(
            {
                "login": prof.get("login"),
                "name": prof.get("name"),
                "blog": prof.get("blog"),
                "location": prof.get("location"),
                "email": prof.get("email"),
                "twitter_username": prof.get("twitter_username"),
                "public_repos": prof.get("public_repos"),
                "flagged_opsec_repos": sorted(flagged_repos),
                "domain_like_repos": sorted(domain_like_repos),
                "commit_emails": {k: sorted(v) for k, v in sorted(commit_emails.items())},
            }
        )
    return results


def parse_breach_artifacts(run_dir: Path) -> list[dict[str, Any]]:
    b_dir = run_dir / "breach"
    if not b_dir.exists():
        return []

    rows: list[dict[str, Any]] = []
    for jf in sorted(b_dir.glob("hudsonrock-*.json")):
        try:
            data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        stealers = data.get("stealers") or []
        total = data.get("total", len(stealers))
        rows.append(
            {
                "artifact": jf.name,
                "stealer_hits": len(stealers) if isinstance(stealers, list) and stealers else (total if isinstance(total, int) else 0),
                "message": data.get("message", ""),
            }
        )
    return rows


def parse_holehe_artifacts(run_dir: Path) -> dict[str, list[str]]:
    h_dir = run_dir / "holehe"
    if not h_dir.exists():
        return {}

    hits_by_email: dict[str, list[str]] = {}
    for tf in sorted(h_dir.glob("*.txt")):
        email = tf.stem
        hits: list[str] = []
        for line in tf.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s.startswith("[+]"):
                continue
            # Filter out Holehe's legend line
            if "Email used" in s and "Email not used" in s:
                continue
            hits.append(s[3:].strip())
        hits_by_email[email] = hits
    return hits_by_email


def parse_username_artifacts(
    run_dir: Path,
    seed_handles: list[str],
    confirmed_urls: set[str],
) -> dict[str, Any]:
    """Cross-correlate Sherlock CSV and Maigret JSON, filtering noise & recursive spidering."""
    seed_lower = {h.lower() for h in seed_handles}

    sherlock_hits: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    s_dir = run_dir / "sherlock"
    if s_dir.exists():
        for cf in sorted(s_dir.glob("*.csv")):
            handle = cf.stem
            with cf.open(encoding="utf-8", errors="replace") as f:
                for row in csv.DictReader(f):
                    site = row.get("name", "").strip()
                    if not site:
                        continue
                    try:
                        status = int(row.get("http_status") or 0)
                    except ValueError:
                        status = 0
                    sherlock_hits[handle][norm_site(site)] = {
                        "site": site,
                        "url": row.get("url_user", "").strip(),
                        "http_status": status,
                    }

    maigret_hits: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    recursive_spider_files: list[dict[str, Any]] = []
    m_dir = run_dir / "maigret"
    if m_dir.exists():
        for jf in sorted(m_dir.glob("report_*_simple.json")):
            handle = jf.name[len("report_") : -len("_simple.json")]
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            claimed = {
                k: v for k, v in data.items() if isinstance(v, dict) and (v.get("status") or {}).get("status") == "Claimed"
            }
            if seed_lower and handle.lower() not in seed_lower:
                recursive_spider_files.append({"spidered_handle": handle, "claimed_count": len(claimed), "file": jf.name})
                continue
            for site, info in claimed.items():
                maigret_hits[handle][norm_site(site)] = {
                    "site": site,
                    "url": str(info.get("url_user", "")).strip(),
                }

    # Detect Sherlock sites that match across ALL tested handles (common soft-404 signature when >=2 handles tested)
    sherlock_handles = list(sherlock_hits.keys())
    sherlock_common_sites: set[str] = set()
    if len(sherlock_handles) >= 2:
        common = set(sherlock_hits[sherlock_handles[0]].keys())
        for h in sherlock_handles[1:]:
            common &= set(sherlock_hits[h].keys())
        sherlock_common_sites = common

    confirmed_hosts_paths = {u.rstrip("/").lower() for u in confirmed_urls}
    per_handle: dict[str, dict[str, list[dict[str, Any]]]] = {}

    for handle in sorted(set(sherlock_hits.keys()) | set(maigret_hits.keys())):
        s_map = sherlock_hits.get(handle, {})
        m_map = maigret_hits.get(handle, {})
        buckets: dict[str, list[dict[str, Any]]] = {
            "confirmed": [],
            "probable_multi_tool": [],
            "unverified_single_tool": [],
            "likely_false_positive": [],
        }

        for nsite in sorted(set(s_map.keys()) | set(m_map.keys())):
            s_entry = s_map.get(nsite)
            m_entry = m_map.get(nsite)
            site_label = (m_entry or s_entry)["site"]
            url = (m_entry or s_entry)["url"]
            http_status = s_entry["http_status"] if s_entry else None
            sources = [name for name, present in (("sherlock", bool(s_entry)), ("maigret", bool(m_entry))) if present]

            record = {
                "site": site_label,
                "url": url,
                "sources": sources,
                "sherlock_http_status": http_status,
            }

            # Classification heuristics
            url_norm = url.rstrip("/").lower()
            is_linked = any(url_norm == cu or (urlparse(url_norm).netloc and urlparse(url_norm).netloc == urlparse(cu).netloc and handle.lower() in cu) for cu in confirmed_hosts_paths)

            if is_linked:
                buckets["confirmed"].append(record)
            elif http_status is not None and http_status != 200:
                record["reason"] = f"non-200 HTTP status ({http_status})"
                buckets["likely_false_positive"].append(record)
            elif s_entry and m_entry:
                buckets["probable_multi_tool"].append(record)
            elif s_entry and not m_entry and nsite in sherlock_common_sites:
                record["reason"] = "matched across all tested handles in Sherlock only (soft-404 candidate)"
                buckets["likely_false_positive"].append(record)
            elif m_entry and "filter?search=" in url:
                record["reason"] = "search-query URL rather than direct profile"
                buckets["likely_false_positive"].append(record)
            else:
                buckets["unverified_single_tool"].append(record)

        per_handle[handle] = buckets

    return {
        "handles": per_handle,
        "filtered_maigret_recursive_spiders": recursive_spider_files,
    }


def format_email_badge(email: str, provenance: dict[str, dict[str, Any]]) -> str:
    info = provenance.get(email.strip().lower())
    if not info:
        return ""
    kind = info.get("kind")
    src = info.get("source_seed", "")
    if kind == "exclusive_alias":
        return f" *(exclusive alias of `{src}`)*"
    if kind == "sister_domain":
        return f" *(sister domain of `{src}` — verify ownership)*"
    return ""


def render_markdown(report: dict[str, Any]) -> str:
    provenance: dict[str, dict[str, Any]] = ((report.get("email_expansion") or {}).get("provenance")) or {}
    lines: list[str] = [
        f"# Discovery Post-Processing Summary ({report['run_dir']})",
        "",
        f"> **LOCAL ONLY (Gitignored):** Generated `{report['generated_utc']}` from raw artifacts in `{report['run_dir']}`. Never commit this file to git.",
        "",
    ]

    # 1. Incomplete / Retry Needed
    incomplete = report.get("incomplete_or_errors") or []
    if incomplete:
        lines.extend(["## Incomplete Checks / Retries Needed", ""])
        for item in incomplete:
            lines.append(f"- **{item.get('source')}** (`{item.get('target')}`): {item.get('error')}")
        lines.append("")

    # 2. High-Signal Pivots & New Seeds
    lines.extend(["## High-Signal Pivots & Suggested New Seeds", ""])
    pivots = report.get("pivots_and_suggestions") or []
    if pivots:
        for p in pivots:
            lines.append(f"- {p}")
    else:
        lines.append("- No new cross-identifier pivots detected automatically.")
    lines.append("")

    # 2b. Auto-Expanded Email Aliases & Sister Domains
    expanded_only = (report.get("email_expansion") or {}).get("expanded_only") or []
    if expanded_only:
        mode = (report.get("email_expansion") or {}).get("mode", "all")
        lines.extend([f"## Auto-Expanded Email Aliases (mode=`{mode}`)", ""])
        lines.append("Include these expanded variants alongside explicit `PII/ME.md` seeds during manual HIBP / DeHashed breach checks:")
        lines.append("")
        for em in expanded_only:
            lines.append(f"- `{em}`{format_email_badge(em, provenance)}")
        lines.append("")

    # 3. Domain & Infrastructure
    if report["domains"]:
        lines.extend(["## 1. Domain & Web Infrastructure", ""])
        for d in report["domains"]:
            lines.append(f"### `{d['domain']}`")
            lines.append(f"- **WHOIS:** Registrar `{d['whois_registrar'] or 'unknown'}` — Privacy: `{d['whois_privacy']}`")
            lines.append(f"- **DNS A / NS / MX:** A={d['a_records'] or 'none'} | NS={d['ns_records'] or 'none'} | MX={d['mx_records'] or 'none'}")
            lines.append(f"- **Email / Cert Hygiene:** DMARC={'present' if d['has_dmarc'] else '**MISSING**'} | CAA={'present' if d['has_caa'] else 'missing'}")
            if d["txt_records"]:
                lines.append(f"- **TXT Disclosures:** `{'` | `'.join(d['txt_records'])}`")
            lines.append(f"- **Homepage Scan:** {len(d['external_links'])} external link(s), emails={d['html_emails'] or 'none'}, tracking IDs={d['trackers'] or 'none'}")
            if d["robots_soft_404"]:
                lines.append("- **Soft-404 Detected:** `/robots.txt` returned homepage HTML (ignored as non-robots content).")
            lines.append(f"- **crt.sh Subdomains:** {len(d['crtsh_subdomains'])} ({d['crtsh_status']})")
            lines.append(f"- **Wayback Machine CDX:** {d['wayback_url_count']} URL(s) ({d['wayback_status']})")
            lines.append("")

    # 4. Gravatar
    grav = report["gravatar"]
    if grav["profiles"]:
        lines.extend(["## 2. Gravatar Email-to-Handle Mapping", ""])
        for gp in grav["profiles"]:
            badge = format_email_badge(gp["email"], provenance)
            lines.append(f"- `{gp['email']}`{badge} -> `{gp['profileUrl']}` (username: `{gp['preferredUsername']}`, display: `{gp['displayName']}`)")
        for pv in grav["cross_email_pivots"]:
            lines.append(f"- **[PIVOT]** Shared Gravatar `{pv['profileUrl']}` links: {', '.join(f'`{e}`' for e in pv['linked_emails'])}")
        lines.append("")

    # 5. GitHub
    if report["github"]:
        lines.extend(["## 3. GitHub Public Footprint", ""])
        for gh in report["github"]:
            lines.append(f"### `{gh['login']}` ({gh['public_repos']} public repos)")
            lines.append(f"- **Profile Fields:** name=`{gh['name']}`, location=`{gh['location']}`, blog=`{gh['blog']}`, twitter=`{gh['twitter_username']}`, public email=`{gh['email']}`")
            if gh["flagged_opsec_repos"]:
                lines.append(f"- **High-OPSEC Review Repos:** {', '.join(f'`{r}`' for r in gh['flagged_opsec_repos'])}")
            if gh["domain_like_repos"]:
                lines.append(f"- **Domain-Named Repos (Potential Additional Seeds):** {', '.join(f'`{r}`' for r in gh['domain_like_repos'])}")
            if gh["commit_emails"]:
                lines.append("- **Exposed Commit Author Emails (Sampled Repos):**")
                for author, rlist in gh["commit_emails"].items():
                    lines.append(f"  - `{author}` -> {', '.join(rlist)}")
            lines.append("")

    # 6. Email Registrations (Holehe)
    if report["holehe"]:
        lines.extend(["## 4. Email Registration Hits (Holehe)", ""])
        for email, hits in report["holehe"].items():
            badge = format_email_badge(email, provenance)
            lines.append(f"- **`{email}`**{badge}: {', '.join(hits) if hits else 'no hits'}")
        lines.append("")

    # 7. Breaches / Infostealers
    if report["breach"]:
        lines.extend(["## 5. Infostealer Check (Hudson Rock Free OSINT)", ""])
        for b in report["breach"]:
            lines.append(f"- `{b['artifact']}`: stealer_hits={b['stealer_hits']}")
        lines.append("- *Reminder:* Also check Have I Been Pwned (`haveibeenpwned.com`) manually in a sterile browser across both explicit seeds and expanded aliases (API requires a paid key).")
        lines.append("")

    # 8. Username Enumeration (Deduplicated & Confidence-Bucketed)
    usernames = report["usernames"]
    if usernames["handles"]:
        lines.extend(["## 6. Username Enumeration (Cross-Correlated Sherlock + Maigret)", ""])
        if usernames["filtered_maigret_recursive_spiders"]:
            lines.append("**Filtered Maigret Recursive Spider Noise (Not in Seed Handles):**")
            for sp in usernames["filtered_maigret_recursive_spiders"]:
                lines.append(f"- Skipped `{sp['spidered_handle']}` ({sp['claimed_count']} claimed in `{sp['file']}`) — re-run Maigret with `--no-recursion` to avoid spidering unrelated users.")
            lines.append("")

        for handle, buckets in usernames["handles"].items():
            lines.append(f"### Handle: `{handle}`")
            lines.append(f"- **Confirmed (Cross-Linked from Owned Assets — {len(buckets['confirmed'])}):**")
            for r in buckets["confirmed"]:
                lines.append(f"  - {r['site']}: {r['url']} ({'+'.join(r['sources'])})")
            lines.append(f"- **Probable (Matched by Both Sherlock HTTP 200 & Maigret — {len(buckets['probable_multi_tool'])}):**")
            for r in buckets["probable_multi_tool"]:
                lines.append(f"  - {r['site']}: {r['url']}")
            lines.append(f"- **Unverified (Single Tool Only — {len(buckets['unverified_single_tool'])}):**")
            for r in buckets["unverified_single_tool"]:
                lines.append(f"  - {r['site']}: {r['url']} ({'+'.join(r['sources'])})")
            lines.append(f"- **Likely False Positives / Filtered ({len(buckets['likely_false_positive'])}):**")
            for r in buckets["likely_false_positive"]:
                lines.append(f"  - {r['site']}: {r['url']} — *{r.get('reason', 'filtered')}*")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Post-process raw OSINT discovery artifacts offline.")
    parser.add_argument("--dir", required=True, type=Path, help="Path to discovery run folder (e.g., /workspace/discovery/2026-11-28)")
    parser.add_argument("--pii", type=Path, default=Path("/workspace/PII/ME.md"), help="Optional PII/ME.md path for seed comparison")
    args = parser.parse_args()

    run_dir: Path = args.dir
    if not run_dir.exists():
        print(f"Discovery directory not found: {run_dir}", file=sys.stderr)
        return 2

    seeds = {"domains": [], "emails": [], "handles": []}
    if parse_pii_me and args.pii.exists():
        seeds = parse_pii_me(args.pii)

    # Load run-meta.json if present (captures email_expansion and incomplete_or_errors)
    run_meta: dict[str, Any] = {}
    meta_path = run_dir / "run-meta.json"
    if meta_path.exists():
        try:
            run_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            run_meta = {}

    email_expansion = run_meta.get("email_expansion")
    if not email_expansion and expand_email_aliases and seeds["emails"]:
        email_expansion = expand_email_aliases(seeds["emails"], mode="all")
    email_provenance: dict[str, dict[str, Any]] = ((email_expansion or {}).get("provenance")) or {}

    domains = parse_domain_artifacts(run_dir)
    gravatar = parse_gravatar_artifacts(run_dir)
    github = parse_github_artifacts(run_dir)
    breach = parse_breach_artifacts(run_dir)
    holehe = parse_holehe_artifacts(run_dir)

    # Build set of confirmed URLs from owned domain homepage, Gravatar (excluding unverified sister domains), and GitHub profiles
    confirmed_urls: set[str] = set()
    for d in domains:
        confirmed_urls.update(d["external_links"])
    for gp in gravatar["profiles"]:
        prov_kind = (email_provenance.get(str(gp.get("email", "")).lower()) or {}).get("kind", "seed")
        if gp.get("profileUrl") and prov_kind != "sister_domain":
            confirmed_urls.add(gp["profileUrl"])
    for gh in github:
        confirmed_urls.add(f"https://github.com/{gh['login']}")
        if gh.get("twitter_username"):
            confirmed_urls.add(f"https://twitter.com/{gh['twitter_username']}")

    usernames = parse_username_artifacts(run_dir, seeds["handles"], confirmed_urls)

    # Collect incomplete / error entries from run-meta.json plus domain statuses
    incomplete: list[dict[str, Any]] = list(run_meta.get("incomplete_or_errors") or [])
    for d in domains:
        if d["crtsh_status"] != "ok" and not any(x.get("source") == "crt.sh" and x.get("target") == d["domain"] for x in incomplete):
            incomplete.append({"source": "crt.sh", "target": d["domain"], "error": d["crtsh_status"]})
        if d["wayback_status"] != "ok" and not any("wayback" in str(x.get("source", "")).lower() and x.get("target") == d["domain"] for x in incomplete):
            incomplete.append({"source": "web.archive.org CDX", "target": d["domain"], "error": d["wayback_status"]})

    # Synthesize pivots & new seed suggestions
    pivots: list[str] = []
    seed_handles_lower = {h.lower() for h in seeds["handles"]}
    seed_domains_lower = {d.lower() for d in seeds["domains"]}

    # Flag hits on auto-expanded sister domains so the user verifies ownership before attributing
    sister_hits: dict[str, list[str]] = defaultdict(list)
    for gp in gravatar["profiles"]:
        em = str(gp.get("email", "")).lower()
        if (email_provenance.get(em) or {}).get("kind") == "sister_domain":
            sister_hits[em].append("Gravatar")
    for em, hits in holehe.items():
        if hits and (email_provenance.get(em.lower()) or {}).get("kind") == "sister_domain":
            sister_hits[em.lower()].append(f"Holehe ({len(hits)} site(s))")
    for em, sources in sister_hits.items():
        src_seed = (email_provenance.get(em) or {}).get("source_seed", "")
        pivots.append(
            f"**Sister-domain hit requires ownership verification:** `{em}` (expanded from `{src_seed}`) "
            f"matched in {', '.join(sources)} — confirm you own it before attributing (and add to `PII/ME.md` if confirmed)."
        )

    for pv in gravatar["cross_email_pivots"]:
        pivots.append(f"**Cross-email Gravatar pivot:** {', '.join(f'`{e}`' for e in pv['linked_emails'])} all resolve to `{pv['profileUrl']}`.")
    for h in gravatar["discovered_handles"]:
        if h.lower() not in seed_handles_lower:
            pivots.append(f"**New handle seed discovered via Gravatar:** `{h}` (not currently in `PII/ME.md` handles).")
    for gh in github:
        if gh.get("location"):
            pivots.append(f"**GitHub profile location disclosure:** `{gh['login']}` publishes location `{gh['location']}`.")
        if gh.get("flagged_opsec_repos"):
            pivots.append(f"**High-OPSEC GitHub repos to audit manually/with TruffleHog:** {', '.join(f'`{r}`' for r in gh['flagged_opsec_repos'])}.")
        for dom_repo in gh.get("domain_like_repos") or []:
            if dom_repo.lower() not in seed_domains_lower:
                pivots.append(f"**Potential additional domain seed from GitHub repo name:** `{dom_repo}`.")
        for author, rlist in (gh.get("commit_emails") or {}).items():
            if "noreply" not in author.lower():
                pivots.append(f"**Git commit email exposure:** `{author}` exposed in {len(rlist)} sampled repo(s).")
    for d in domains:
        if not d["has_dmarc"]:
            pivots.append(f"**Missing DMARC record** on `{d['domain']}` (`_dmarc.{d['domain']}` TXT not found — weakens anti-spoofing posture).")

    report = {
        "run_dir": str(run_dir),
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "incomplete_or_errors": incomplete,
        "pivots_and_suggestions": pivots,
        "email_expansion": email_expansion,
        "domains": domains,
        "gravatar": gravatar,
        "github": github,
        "holehe": holehe,
        "breach": breach,
        "usernames": usernames,
    }

    (run_dir / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (run_dir / "summary.md").write_text(render_markdown(report), encoding="utf-8")
    print(f"Wrote {run_dir / 'summary.md'} and {run_dir / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
