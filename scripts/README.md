# Scripts

Passive, read-only helper scripts for repeatable self-OSINT collection and offline post-processing inside the hardened Docker container.

## Available Scripts

| Script | Mode | Purpose |
| :--- | :--- | :--- |
| [run_discovery.py](run_discovery.py) | Containerized passive collection | Parses seeds at runtime from `/workspace/PII/ME.md`, automatically expands email provider aliases & sister domains (`--email-aliases {all,strict,none}`), runs selected modules (`domain`, `gravatar`, `github`, `breach`, `sherlock`, `maigret`, `holehe`) with retry/backoff, soft-404 detection, and `--no-recursion` safe defaults, saving raw outputs to `/workspace/discovery/<YYYY-MM-DD>/`. |
| [postprocess.py](postprocess.py) | Offline only (zero network calls) | Reads a raw `/workspace/discovery/<YYYY-MM-DD>/` run, deduplicates and cross-correlates Sherlock + Maigret + Holehe + Gravatar + GitHub + Domain outputs, tags auto-expanded alias vs. sister-domain hits for ownership verification, filters common false positives (non-200 status codes, soft-404s, Maigret recursive spider noise, Holehe legend lines), and writes `summary.md` and `summary.json`. |

## Automatic Email Alias Expansion

`run_discovery.py` automatically expands emails parsed from `PII/ME.md` so you do not need to manually list every provider domain variant:

| Tier | Provider / Rule | Domains / Variants | Ownership Guarantee |
| :--- | :--- | :--- | :--- |
| **Exclusive alias** (`all`, `strict`) | **Google / Gmail** | `gmail.com` ↔ `googlemail.com`, plus dot-stripping & `+tag` stripping | Same mailbox guaranteed |
| **Exclusive alias** (`all`, `strict`) | **Proton** | `protonmail.com` ↔ `proton.me` ↔ `pm.me` ↔ `protonmail.ch` | Same account namespace guaranteed |
| **Exclusive alias** (`all`, `strict`) | **Apple iCloud** | `icloud.com` ↔ `me.com` ↔ `mac.com` | Same Apple ID namespace guaranteed |
| **Exclusive alias** (`all`, `strict`) | **General `+tag`** | `local+tag@domain` → `local@domain` | Same mailbox |
| **Sister domain** (`all` only) | **Microsoft** | `live.com` ↔ `hotmail.com` ↔ `outlook.com` ↔ `msn.com` | **Not automatically routed** — verify ownership before attributing |
| **Sister domain** (`all` only) | **Yahoo** | `yahoo.com` ↔ `ymail.com` ↔ `rocketmail.com` | **Not automatically routed** — verify ownership before attributing |

Use `--email-aliases strict` if you have a common local part and want to avoid probing Microsoft/Yahoo sister domains, or `--email-aliases none` to query only the exact addresses listed in `PII/ME.md`.

## Usage Examples

```bash
# 1. Preview parsed seeds, auto-expanded email aliases, and planned modules (zero network calls)
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --dry-run

# 2. Run a targeted pass using only guaranteed exclusive aliases (skips Microsoft/Yahoo sister domains)
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules gravatar,breach,holehe --email-aliases strict

# 3. Run a targeted pass (e.g., domain + gravatar + github + breach)
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules domain,gravatar,github,breach

# 4. Run the full passive suite
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules all

# 5. Post-process raw outputs offline into discovery/<YYYY-MM-DD>/summary.md & summary.json
docker compose exec -T osint python3 /workspace/scripts/postprocess.py --dir /workspace/discovery/$(date -u +%F)
```

## Guidelines

- Always execute scripts inside the OSINT Docker container (`docker compose exec -T osint ...` or `docker compose run --rm osint ...`).
- Never hardcode personal identifiers, domains, emails, handles, or API keys—read inputs from CLI arguments, environment variables, or `/workspace/PII/` at runtime.
- Write all raw outputs and post-processed summaries to `/workspace/discovery/` (gitignored).
- Clearly document every outbound domain or API a script contacts.
