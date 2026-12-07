# IOC Enrichment Service

A small FastAPI service that takes an indicator of compromise (an IP, a domain or a file hash),
looks it up in threat-intel sources at the same time, and returns one verdict:
`malicious`, `suspicious`, `benign` or `unknown`.

It is the "enrich" step of a SOAR playbook, built as a standalone service.

```
POST /enrich {"value": "118.25.6.39"}
        │
        ├─ detect type (ip / domain / hash)
        ├─ query AbuseIPDB + VirusTotal concurrently (retries, backoff, timeouts)
        └─ combine scores → verdict
```

## Run it locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env            # add your keys
pytest -q                       # 17 tests, no network needed
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs for the interactive API docs, or:

```bash
curl -s -X POST http://127.0.0.1:8000/enrich \
  -H "X-API-Key: <your SERVICE_API_KEY>" -H "Content-Type: application/json" \
  -d '{"value": "118.25.6.39"}' | python -m json.tool
```

Free API keys:
- AbuseIPDB (IPs): https://www.abuseipdb.com/register — 1,000 checks/day
- VirusTotal (IPs, domains, hashes): https://www.virustotal.com/gui/join-us — 4 requests/min, 500/day, non-commercial

## Layout

| Path | What it does |
| --- | --- |
| `app/main.py` | Routes, API-key auth, shared HTTP client, concurrent fan-out |
| `app/ioc.py` | Detects IP vs. domain vs. hash |
| `app/providers/` | One class per threat-intel source; `base.py` holds retry/backoff |
| `app/scoring.py` | Turns provider scores into one verdict |
| `tests/` | Unit and API tests with fake providers |
| `.github/workflows/ci.yml` | Lint + tests on every push and PR |

## Build plan

- [x] **Phase 1 — Core service:** FastAPI, two providers, scoring, tests, CI
- [ ] **Phase 2 — Make it yours:** read every file, run it with real keys, then add one feature yourself
      (ideas: caching results for an hour so you don't burn the VirusTotal quota; a `/enrich/batch` endpoint;
      a third provider such as URLhaus or AlienVault OTX)
- [ ] **Phase 3 — Infrastructure-as-code:** deploy to AWS with Terraform
  - Wrap the app for Lambda with `mangum`
  - Terraform: Lambda function, API Gateway HTTP API, IAM role, keys in SSM Parameter Store
  - Remote state in an S3 bucket
  - Add a deploy job to CI that runs `terraform plan` on PRs and `apply` on merge to `main`
- [ ] **Phase 4 — SOC flavor (optional):** an endpoint that takes raw email text, extracts every IP, domain
      and hash in it, and enriches them all — the start of a phishing-triage playbook

## Design choices worth explaining in an interview

- **Fail soft:** one provider timing out returns `ok: false` for that provider; the request still succeeds.
- **Worst score wins:** a missed threat costs a SOC more than an extra analyst review.
- **Concurrency:** `asyncio.gather` queries all providers at once, so latency is the slowest provider, not the sum.
- **Rate limits:** retries honor `Retry-After` on 429s; caching (Phase 2) is the real fix for tight quotas.
- **Secrets:** keys come from the environment, never the code; the service's own API key is compared in
  constant time.
