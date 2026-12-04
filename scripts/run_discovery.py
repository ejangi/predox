#!/usr/bin/env python3
"""
Passive Self-OSINT Discovery Runner (Container-First)

Reads seed identifiers at runtime from /workspace/PII/ME.md (never hardcoded),
runs selected passive/low-noise OSINT modules inside the hardened Docker
container, and writes raw outputs under /workspace/discovery/<YYYY-MM-DD>/.

Outbound endpoints contacted depend on enabled modules:
  - domain:   System DNS resolver (dig), registrar WHOIS, rdap.org, crt.sh,
              web.archive.org (CDX API), target owned domains (HTTP GET/HEAD)
  - gravatar: gravatar.com (public MD5 JSON endpoint)
  - github:   api.github.com (public unauthenticated profile/repos/commits)
  - breach:   cavalier.hudsonrock.com (public free OSINT infostealer API)
  - sherlock: Sites in Sherlock's dataset
  - maigret:  Top-N sites in Maigret's dataset (--no-recursion by default)
  - holehe:   ~120 sites in Holehe's silent registration dataset
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = "self-osint-audit/1.0 (passive self-audit)"
ALL_MODULES = ["domain", "gravatar", "github", "breach", "sherlock", "maigret", "holehe"]
ALIAS_MODES = ("all", "strict", "none")

# Guaranteed / exclusive provider alias namespaces: the provider reserves the
# same local part across all domains in the group for the same account owner.
EXCLUSIVE_EMAIL_DOMAIN_GROUPS: dict[str, tuple[str, ...]] = {
    "google": ("gmail.com", "googlemail.com"),
    "proton": ("protonmail.com", "proton.me", "pm.me", "protonmail.ch"),
    "apple": ("icloud.com", "me.com", "mac.com"),
}

# Provider sister-domain ecosystems: users frequently register or link aliases
# across these domains, but the provider does NOT automatically route between
# them and unrelated users can own the sibling on common local parts. Hits on
# sister domains must be verified for ownership before attributing.
SISTER_EMAIL_DOMAIN_GROUPS: dict[str, tuple[str, ...]] = {
    "microsoft": ("live.com", "hotmail.com", "outlook.com", "msn.com"),
    "yahoo": ("yahoo.com", "ymail.com", "rocketmail.com"),
}


def expand_email_aliases(emails: list[str], *, mode: str = "all") -> dict[str, Any]:
    """Expand seed emails into provider aliases and optional sister-domain variants.

    Modes:
      - "all":    Expand exclusive provider aliases + normalization AND sister domains.
      - "strict": Expand only exclusive provider aliases + normalization (same-owner guaranteed).
      - "none":   Keep only exact seed emails from PII/ME.md.
    """
    if mode not in ALIAS_MODES:
        raise ValueError(f"Invalid email alias mode: {mode!r}. Expected one of {ALIAS_MODES}")

    expanded: list[str] = []
    provenance: dict[str, dict[str, Any]] = {}

    def register(addr: str, *, kind: str, source_seed: str, provider: str | None = None, note: str = "") -> None:
        norm = addr.strip().lower()
        if not norm or "@" not in norm:
            return
        if norm not in provenance:
            expanded.append(norm)
            provenance[norm] = {
                "kind": kind,
                "source_seed": source_seed,
                "provider": provider,
                "note": note,
            }
        elif kind == "seed" and provenance[norm]["kind"] != "seed":
            # Explicit seed in PII/ME.md always takes precedence over derived provenance.
            provenance[norm] = {
                "kind": "seed",
                "source_seed": norm,
                "provider": None,
                "note": "",
            }

    # Register all explicit seeds first so explicit entries always keep kind="seed".
    normalized_seeds: list[str] = []
    for raw in emails:
        norm = raw.strip().lower()
        if not norm or "@" not in norm:
            continue
        if norm not in normalized_seeds:
            normalized_seeds.append(norm)
        register(norm, kind="seed", source_seed=norm)

    if mode == "none":
        return {
            "mode": mode,
            "seed_emails": normalized_seeds,
            "expanded_emails": expanded,
            "expanded_only": [],
            "provenance": provenance,
        }

    exclusive_lookup = {
        dom: (provider, group)
        for provider, group in EXCLUSIVE_EMAIL_DOMAIN_GROUPS.items()
        for dom in group
    }
    sister_lookup = {
        dom: (provider, group)
        for provider, group in SISTER_EMAIL_DOMAIN_GROUPS.items()
        for dom in group
    }

    for seed in normalized_seeds:
        local, domain = seed.split("@", 1)
        base_local = local.split("+", 1)[0] if "+" in local else local

        # Plus-tag subaddressing normalization (applies broadly across providers)
        if base_local and base_local != local:
            register(
                f"{base_local}@{domain}",
                kind="exclusive_alias",
                source_seed=seed,
                provider="plus-tag",
                note="Base address without +tag subaddressing",
            )

        # Exclusive provider domain alias groups (Google, Proton, Apple)
        if domain in exclusive_lookup:
            provider, group = exclusive_lookup[domain]
            canonical_local = base_local.replace(".", "") if provider == "google" else base_local
            if canonical_local and canonical_local != base_local:
                register(
                    f"{canonical_local}@{domain}",
                    kind="exclusive_alias",
                    source_seed=seed,
                    provider=provider,
                    note="Google dot-insensitive canonical local part",
                )
            for alt_domain in group:
                if alt_domain == domain:
                    continue
                target_local = canonical_local or base_local
                register(
                    f"{target_local}@{alt_domain}",
                    kind="exclusive_alias",
                    source_seed=seed,
                    provider=provider,
                    note=f"Exclusive {provider} alias domain",
                )

        # Provider sister-domain groups (Microsoft, Yahoo)
        if mode == "all" and domain in sister_lookup:
            provider, group = sister_lookup[domain]
            for alt_domain in group:
                if alt_domain == domain:
                    continue
                register(
                    f"{base_local}@{alt_domain}",
                    kind="sister_domain",
                    source_seed=seed,
                    provider=provider,
                    note=f"{provider.title()} sister domain — verify ownership before attributing",
                )

    expanded_only = [e for e in expanded if provenance[e]["kind"] != "seed"]
    return {
        "mode": mode,
        "seed_emails": normalized_seeds,
        "expanded_emails": expanded,
        "expanded_only": expanded_only,
        "provenance": provenance,
    }


def parse_pii_me(path: Path) -> dict[str, list[str]]:
    """Parse domains, emails, and handles from PII/ME.md without storing PII in code."""
    if not path.exists():
        raise FileNotFoundError(f"Seed file not found: {path}")

    text = path.read_text(encoding="utf-8", errors="replace")
    domains: list[str] = []
    emails: list[str] = []
    handles: list[str] = []

    def add_unique(target: list[str], value: str) -> None:
        v = value.strip().strip("`").strip()
        if not v or v.startswith("_(") or v.startswith("<"):
            return
        if v not in target:
            target.append(v)

    # Parse primary table rows (| Type | Value | Notes |)
    for line in text.splitlines():
        if line.strip().startswith("|") and line.count("|") >= 3:
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cols) < 2 or cols[0].lower() in ("type", ":---", "---"):
                continue
            label = cols[0].lower()
            val = cols[1].strip("` ")
            if "domain" in label or "website" in label:
                host = re.sub(r"^https?://", "", val, flags=re.I).split("/")[0]
                if "." in host:
                    add_unique(domains, host.lower())
            elif "email" in label and "@" in val:
                add_unique(emails, val.lower())
            elif "handle" in label or "username" in label:
                add_unique(handles, val.split()[0])

    # Parse bulleted sections under ### headings
    section = ""
    for line in text.splitlines():
        m = re.match(r"^###\s+(.+)$", line.strip())
        if m:
            section = m.group(1).lower()
            continue
        b = re.match(r"^-\s+`?([^`\s(]+)`?", line.strip())
        if not b:
            continue
        val = b.group(1).strip()
        if val.startswith("_("):
            continue
        if "domain" in section or "website" in section:
            host = re.sub(r"^https?://", "", val, flags=re.I).split("/")[0]
            if "." in host:
                add_unique(domains, host.lower())
        elif "email" in section and "@" in val:
            add_unique(emails, val.lower())
        elif "handle" in section or "username" in section:
            add_unique(handles, val)

    return {"domains": domains, "emails": emails, "handles": handles}


def fetch_with_retry(
    url: str,
    *,
    timeout: int = 20,
    retries: int = 3,
    backoff: float = 2.0,
) -> dict[str, Any]:
    """HTTP GET with polite User-Agent, retry/backoff on 429/5xx, and metadata."""
    last_err = ""
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
                return {
                    "ok": True,
                    "status": resp.status,
                    "url": resp.geturl(),
                    "content_type": resp.headers.get("Content-Type", ""),
                    "headers": dict(resp.headers.items()),
                    "body": body,
                    "error": "",
                }
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}: {e.reason}"
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(backoff * attempt)
                continue
            body = b""
            try:
                body = e.read()
            except Exception:
                pass
            return {
                "ok": False,
                "status": e.code,
                "url": url,
                "content_type": e.headers.get("Content-Type", "") if e.headers else "",
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": body,
                "error": last_err,
            }
        except Exception as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue
    return {
        "ok": False,
        "status": 0,
        "url": url,
        "content_type": "",
        "headers": {},
        "body": b"",
        "error": last_err,
    }


def run_cmd(cmd: list[str], timeout: int = 180) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {timeout}s"


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._@-]+", "_", value)


def run_domain_module(domains: list[str], out_dir: Path, status_log: list[dict[str, Any]]) -> None:
    d_dir = out_dir / "domain"
    d_dir.mkdir(parents=True, exist_ok=True)

    for domain in domains:
        prefix = safe_name(domain)
        print(f"[domain] Auditing {domain} ...")

        # WHOIS
        rc, out, err = run_cmd(["whois", domain], timeout=30)
        (d_dir / f"{prefix}-whois.txt").write_text(out + ("\n" + err if err else ""), encoding="utf-8")

        # RDAP
        rdap = fetch_with_retry(f"https://rdap.org/domain/{domain}", timeout=20, retries=2)
        if rdap["ok"]:
            (d_dir / f"{prefix}-rdap.json").write_bytes(rdap["body"])
        else:
            status_log.append({"module": "domain", "target": domain, "source": "rdap.org", "error": rdap["error"]})

        # DNS records
        dns_lines: list[str] = []
        for rr in ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA"]:
            _, dout, _ = run_cmd(["dig", "+noall", "+answer", domain, rr], timeout=15)
            dns_lines.append(f"--- {rr} {domain} ---\n{dout.strip()}")
        _, dmarc_out, _ = run_cmd(["dig", "+noall", "+answer", f"_dmarc.{domain}", "TXT"], timeout=15)
        dns_lines.append(f"--- TXT _dmarc.{domain} ---\n{dmarc_out.strip()}")
        (d_dir / f"{prefix}-dns.txt").write_text("\n".join(dns_lines) + "\n", encoding="utf-8")

        # Homepage + soft-404 baseline
        home = fetch_with_retry(f"https://{domain}", timeout=20, retries=2)
        home_hash = hashlib.sha256(home["body"]).hexdigest() if home["body"] else ""
        (d_dir / f"{prefix}-headers.json").write_text(
            json.dumps(
                {
                    "status": home["status"],
                    "final_url": home["url"],
                    "content_type": home["content_type"],
                    "headers": home["headers"],
                    "body_bytes": len(home["body"]),
                    "body_sha256": home_hash,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        if home["body"]:
            (d_dir / f"{prefix}-homepage.html").write_bytes(home["body"])

        # Probe robots.txt & sitemap.xml with soft-404 detection
        probe_meta: dict[str, Any] = {}
        for asset in ["robots.txt", "sitemap.xml"]:
            res = fetch_with_retry(f"https://{domain}/{asset}", timeout=15, retries=2)
            body_hash = hashlib.sha256(res["body"]).hexdigest() if res["body"] else ""
            is_soft_404 = bool(home_hash and body_hash == home_hash) or (
                asset == "robots.txt" and "text/html" in res["content_type"].lower()
            )
            probe_meta[asset] = {
                "status": res["status"],
                "content_type": res["content_type"],
                "bytes": len(res["body"]),
                "soft_404": is_soft_404,
            }
            if res["ok"] and not is_soft_404:
                (d_dir / f"{prefix}-{asset}").write_bytes(res["body"])
        (d_dir / f"{prefix}-assets-meta.json").write_text(json.dumps(probe_meta, indent=2), encoding="utf-8")

        # Certificate Transparency (crt.sh) with retries
        crt_url = f"https://crt.sh/?q={urllib.parse.quote('%.' + domain)}&output=json"
        crt = fetch_with_retry(crt_url, timeout=30, retries=3, backoff=3.0)
        if crt["ok"] and crt["body"].strip().startswith(b"["):
            (d_dir / f"{prefix}-crtsh.json").write_bytes(crt["body"])
            try:
                entries = json.loads(crt["body"].decode("utf-8", errors="replace"))
                subs = sorted(
                    {
                        line.strip().lower()
                        for e in entries
                        for line in str(e.get("name_value", "")).splitlines()
                        if line.strip()
                    }
                )
                (d_dir / f"{prefix}-crtsh-subdomains.txt").write_text("\n".join(subs) + "\n", encoding="utf-8")
            except Exception as e:
                status_log.append({"module": "domain", "target": domain, "source": "crt.sh", "error": f"parse error: {e}"})
        else:
            status_log.append(
                {
                    "module": "domain",
                    "target": domain,
                    "source": "crt.sh",
                    "error": crt["error"] or f"Unexpected response (HTTP {crt['status']})",
                }
            )

        # Wayback Machine CDX API with retries
        wb_url = (
            f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(domain + '/*')}"
            "&output=json&collapse=urlkey&limit=100"
        )
        wb = fetch_with_retry(wb_url, timeout=25, retries=3, backoff=3.0)
        if wb["ok"] and wb["body"].strip().startswith(b"["):
            (d_dir / f"{prefix}-wayback-cdx.json").write_bytes(wb["body"])
        else:
            status_log.append(
                {
                    "module": "domain",
                    "target": domain,
                    "source": "web.archive.org CDX",
                    "error": wb["error"] or f"Unexpected response (HTTP {wb['status']})",
                }
            )


def run_gravatar_module(emails: list[str], out_dir: Path, status_log: list[dict[str, Any]]) -> None:
    g_dir = out_dir / "gravatar"
    g_dir.mkdir(parents=True, exist_ok=True)
    summary: list[dict[str, Any]] = []

    for email in emails:
        norm = email.strip().lower()
        md5 = hashlib.md5(norm.encode("utf-8")).hexdigest()
        res = fetch_with_retry(f"https://gravatar.com/{md5}.json", timeout=15, retries=2)
        item: dict[str, Any] = {"email": norm, "md5": md5, "status": res["status"], "found": False}
        if res["ok"] and res["body"].strip().startswith(b"{"):
            (g_dir / f"{safe_name(norm)}.json").write_bytes(res["body"])
            item["found"] = True
            try:
                data = json.loads(res["body"].decode("utf-8", errors="replace"))
                entry = (data.get("entry") or [{}])[0]
                item["preferredUsername"] = entry.get("preferredUsername")
                item["displayName"] = entry.get("displayName")
                item["profileUrl"] = entry.get("profileUrl")
            except Exception:
                pass
        elif res["status"] not in (200, 404):
            status_log.append({"module": "gravatar", "target": norm, "source": "gravatar.com", "error": res["error"]})
        summary.append(item)

    (g_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def run_github_module(
    handles: list[str],
    out_dir: Path,
    status_log: list[dict[str, Any]],
    max_commit_repos: int = 12,
) -> None:
    gh_dir = out_dir / "github"
    gh_dir.mkdir(parents=True, exist_ok=True)

    for handle in handles:
        print(f"[github] Checking public GitHub footprint for {handle} ...")
        prof = fetch_with_retry(f"https://api.github.com/users/{urllib.parse.quote(handle)}", timeout=15, retries=2)
        (gh_dir / f"{safe_name(handle)}-profile.json").write_bytes(prof["body"] or b"{}")
        if not prof["ok"]:
            if prof["status"] != 404:
                status_log.append({"module": "github", "target": handle, "source": "api.github.com", "error": prof["error"]})
            continue

        repos_res = fetch_with_retry(
            f"https://api.github.com/users/{urllib.parse.quote(handle)}/repos?per_page=100&sort=updated",
            timeout=15,
            retries=2,
        )
        (gh_dir / f"{safe_name(handle)}-repos.json").write_bytes(repos_res["body"] or b"[]")

        # Inspect recent commits across owned non-fork repos for exposed author emails
        commit_authors: list[dict[str, Any]] = []
        if repos_res["ok"]:
            try:
                repos = json.loads(repos_res["body"].decode("utf-8", errors="replace"))
                owned = [r for r in repos if isinstance(r, dict) and not r.get("fork")][:max_commit_repos]
                for r in owned:
                    rname = r.get("name", "")
                    cres = fetch_with_retry(
                        f"https://api.github.com/repos/{urllib.parse.quote(handle)}/{urllib.parse.quote(rname)}/commits?per_page=5",
                        timeout=15,
                        retries=1,
                    )
                    if not cres["ok"]:
                        if cres["status"] == 403:
                            status_log.append(
                                {
                                    "module": "github",
                                    "target": f"{handle}/{rname}",
                                    "source": "api.github.com commits",
                                    "error": "Rate limited (HTTP 403) — set GITHUB_TOKEN or clone locally to audit all repos",
                                }
                            )
                            break
                        continue
                    commits = json.loads(cres["body"].decode("utf-8", errors="replace"))
                    for c in commits:
                        for role in ("author", "committer"):
                            info = (c.get("commit") or {}).get(role) or {}
                            em = info.get("email")
                            nm = info.get("name")
                            if em and em != "noreply@github.com":
                                commit_authors.append({"repo": rname, "role": role, "name": nm, "email": em})
            except Exception as e:
                status_log.append({"module": "github", "target": handle, "source": "commits parse", "error": str(e)})

        (gh_dir / f"{safe_name(handle)}-commit-authors.json").write_text(
            json.dumps(commit_authors, indent=2), encoding="utf-8"
        )


def run_breach_module(
    domains: list[str],
    emails: list[str],
    out_dir: Path,
    status_log: list[dict[str, Any]],
) -> None:
    b_dir = out_dir / "breach"
    b_dir.mkdir(parents=True, exist_ok=True)

    for domain in domains:
        print(f"[breach] Querying Hudson Rock for domain {domain} ...")
        res = fetch_with_retry(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={urllib.parse.quote(domain)}",
            timeout=20,
            retries=2,
        )
        if res["body"]:
            (b_dir / f"hudsonrock-domain-{safe_name(domain)}.json").write_bytes(res["body"])
        if not res["ok"]:
            status_log.append({"module": "breach", "target": domain, "source": "hudsonrock", "error": res["error"]})

    for email in emails:
        print(f"[breach] Querying Hudson Rock for {email} ...")
        res = fetch_with_retry(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={urllib.parse.quote(email)}",
            timeout=20,
            retries=2,
        )
        if res["body"]:
            (b_dir / f"hudsonrock-email-{safe_name(email)}.json").write_bytes(res["body"])
        if not res["ok"]:
            status_log.append({"module": "breach", "target": email, "source": "hudsonrock", "error": res["error"]})


def run_sherlock_module(handles: list[str], out_dir: Path, timeout: int, status_log: list[dict[str, Any]]) -> None:
    if not handles:
        return
    s_dir = out_dir / "sherlock"
    s_dir.mkdir(parents=True, exist_ok=True)
    print(f"[sherlock] Scanning {len(handles)} handle(s) ...")
    cmd = ["sherlock", *handles, "--print-found", "--csv", "--timeout", str(timeout), "--folderoutput", str(s_dir)]
    rc, out, err = run_cmd(cmd, timeout=max(180, timeout * 25))
    (s_dir / "stdout.txt").write_text(out, encoding="utf-8")
    (s_dir / "stderr.txt").write_text(err, encoding="utf-8")
    if rc != 0:
        status_log.append({"module": "sherlock", "target": ",".join(handles), "source": "sherlock", "error": f"exit {rc}"})


def run_maigret_module(
    handles: list[str],
    out_dir: Path,
    top_sites: int,
    timeout: int,
    recursion: bool,
    status_log: list[dict[str, Any]],
) -> None:
    if not handles:
        return
    m_dir = out_dir / "maigret"
    m_dir.mkdir(parents=True, exist_ok=True)
    for handle in handles:
        print(f"[maigret] Scanning {handle} (top {top_sites}, recursion={recursion}) ...")
        cmd = [
            "maigret",
            handle,
            "--top-sites",
            str(top_sites),
            "--timeout",
            str(timeout),
            "--no-color",
            "--json",
            "simple",
            "--folderoutput",
            str(m_dir),
        ]
        if not recursion:
            cmd.append("--no-recursion")
        rc, out, err = run_cmd(cmd, timeout=max(180, top_sites * 2))
        (m_dir / f"{safe_name(handle)}-stdout.txt").write_text(out, encoding="utf-8")
        (m_dir / f"{safe_name(handle)}-stderr.txt").write_text(err, encoding="utf-8")
        if rc != 0:
            status_log.append({"module": "maigret", "target": handle, "source": "maigret", "error": f"exit {rc}"})


def run_holehe_module(emails: list[str], out_dir: Path, status_log: list[dict[str, Any]]) -> None:
    if not emails:
        return
    h_dir = out_dir / "holehe"
    h_dir.mkdir(parents=True, exist_ok=True)
    for email in emails:
        print(f"[holehe] Checking email registrations for {email} ...")
        rc, out, err = run_cmd(["holehe", "--only-used", "--no-color", "-NP", email], timeout=120)
        (h_dir / f"{safe_name(email)}.txt").write_text(out, encoding="utf-8")
        (h_dir / f"{safe_name(email)}.err").write_text(err, encoding="utf-8")
        if rc != 0:
            status_log.append({"module": "holehe", "target": email, "source": "holehe", "error": f"exit {rc}"})


def main() -> int:
    parser = argparse.ArgumentParser(description="Run passive self-OSINT discovery inside the Docker container.")
    parser.add_argument("--pii", type=Path, default=Path("/workspace/PII/ME.md"), help="Path to PII/ME.md")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory (default: /workspace/discovery/<YYYY-MM-DD>)",
    )
    parser.add_argument(
        "--modules",
        default="all",
        help=f"Comma-separated modules to run ({','.join(ALL_MODULES)}, or 'all')",
    )
    parser.add_argument("--timeout", type=int, default=10, help="Per-site timeout for Sherlock/Maigret (seconds)")
    parser.add_argument("--maigret-top", type=int, default=150, help="Top-N sites for Maigret")
    parser.add_argument(
        "--maigret-recursion",
        action="store_true",
        help="Enable Maigret recursive handle spidering (disabled by default to prevent false-positive explosions)",
    )
    parser.add_argument(
        "--email-aliases",
        choices=ALIAS_MODES,
        default="all",
        help=(
            "Automatic email alias expansion mode: "
            "'all' (default: exclusive aliases + Microsoft/Yahoo sister domains), "
            "'strict' (exclusive aliases & normalization only: Google, Proton, Apple), "
            "'none' (exact emails from PII/ME.md only)"
        ),
    )
    parser.add_argument("--dry-run", action="store_true", help="Print parsed seed counts, expanded emails, and planned modules without network calls")
    args = parser.parse_args()

    seeds = parse_pii_me(args.pii)
    email_expansion = expand_email_aliases(seeds["emails"], mode=args.email_aliases)
    expanded_emails: list[str] = email_expansion["expanded_emails"]
    provenance: dict[str, dict[str, Any]] = email_expansion["provenance"]
    excl_count = sum(1 for v in provenance.values() if v["kind"] == "exclusive_alias")
    sister_count = sum(1 for v in provenance.values() if v["kind"] == "sister_domain")

    selected = ALL_MODULES if args.modules.strip().lower() == "all" else [m.strip().lower() for m in args.modules.split(",") if m.strip()]
    unknown = [m for m in selected if m not in ALL_MODULES]
    if unknown:
        print(f"Unknown module(s): {', '.join(unknown)}. Valid: {', '.join(ALL_MODULES)}", file=sys.stderr)
        return 2

    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    out_dir = args.out or Path(f"/workspace/discovery/{today}")

    print(
        f"Loaded seeds from {args.pii}: "
        f"{len(seeds['domains'])} domain(s), {len(seeds['emails'])} seed email(s) "
        f"-> {len(expanded_emails)} total email(s) (mode={args.email_aliases}: "
        f"+{excl_count} exclusive alias, +{sister_count} sister domain), "
        f"{len(seeds['handles'])} handle(s)"
    )
    print(f"Modules: {', '.join(selected)}")
    print(f"Output directory: {out_dir}")

    if args.dry_run:
        if email_expansion["expanded_only"]:
            print("\nAuto-expanded email variants (for automated modules & manual HIBP/DeHashed checks):")
            for em in email_expansion["expanded_only"]:
                info = provenance[em]
                tag = "exclusive alias" if info["kind"] == "exclusive_alias" else "sister domain — verify ownership"
                print(f"  - {em}  [{tag}; from {info['source_seed']}]")
        print("\nDry run complete — no outbound network requests were made.")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    status_log: list[dict[str, Any]] = []
    meta = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "modules": selected,
        "email_alias_mode": args.email_aliases,
        "seed_counts": {
            "domains": len(seeds["domains"]),
            "seed_emails": len(seeds["emails"]),
            "expanded_emails": len(expanded_emails),
            "handles": len(seeds["handles"]),
        },
        "seeds": seeds,
        "email_expansion": email_expansion,
    }

    if "domain" in selected:
        run_domain_module(seeds["domains"], out_dir, status_log)
    if "gravatar" in selected:
        run_gravatar_module(expanded_emails, out_dir, status_log)
    if "github" in selected:
        run_github_module(seeds["handles"], out_dir, status_log)
    if "breach" in selected:
        run_breach_module(seeds["domains"], expanded_emails, out_dir, status_log)
    if "sherlock" in selected:
        run_sherlock_module(seeds["handles"], out_dir, args.timeout, status_log)
    if "maigret" in selected:
        run_maigret_module(seeds["handles"], out_dir, args.maigret_top, args.timeout, args.maigret_recursion, status_log)
    if "holehe" in selected:
        run_holehe_module(expanded_emails, out_dir, status_log)

    meta["incomplete_or_errors"] = status_log
    (out_dir / "run-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Discovery complete. Metadata written to {out_dir / 'run-meta.json'}")
    print(f"Next step: python3 /workspace/scripts/postprocess.py --dir {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
