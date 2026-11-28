# Scripts

Passive, read-only helper scripts for repeatable self-OSINT collection and offline post-processing inside the hardened Docker container.

## Available Scripts

| Script | Mode | Purpose |
| :--- | :--- | :--- |
| [run_discovery.py](run_discovery.py) | Containerized passive collection | Parses seeds at runtime from `/workspace/PII/ME.md`, runs selected modules (`domain`, `gravatar`, `github`, `breach`, `sherlock`, `maigret`, `holehe`) with retry/backoff, soft-404 detection, and `--no-recursion` safe defaults, saving raw outputs to `/workspace/discovery/<YYYY-MM-DD>/`. |
| [postprocess.py](postprocess.py) | Offline only (zero network calls) | Reads a raw `/workspace/discovery/<YYYY-MM-DD>/` run, deduplicates and cross-correlates Sherlock + Maigret + Holehe + Gravatar + GitHub + Domain outputs, filters common false positives (non-200 status codes, soft-404s, Maigret recursive spider noise, Holehe legend lines), and writes `summary.md` and `summary.json`. |

## Usage Examples

```bash
# 1. Preview parsed seed counts and planned modules (zero network calls)
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --dry-run

# 2. Run a targeted pass (e.g., domain + gravatar + github + breach)
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules domain,gravatar,github,breach

# 3. Run the full passive suite
docker compose exec -T osint python3 /workspace/scripts/run_discovery.py --modules all

# 4. Post-process raw outputs offline into discovery/<YYYY-MM-DD>/summary.md & summary.json
docker compose exec -T osint python3 /workspace/scripts/postprocess.py --dir /workspace/discovery/$(date -u +%F)
```

## Guidelines

- Always execute scripts inside the OSINT Docker container (`docker compose exec -T osint ...` or `docker compose run --rm osint ...`).
- Never hardcode personal identifiers, domains, emails, handles, or API keys—read inputs from CLI arguments, environment variables, or `/workspace/PII/` at runtime.
- Write all raw outputs and post-processed summaries to `/workspace/discovery/` (gitignored).
- Clearly document every outbound domain or API a script contacts.
