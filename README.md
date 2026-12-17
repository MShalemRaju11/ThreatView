# ThreatView - Tiered Threat Intelligence Dashboard
Aggregates IoCs from OSINT feeds, normalizes to Indicator + Observation model, dashboard with Chart.js, search, alerts, PDF/CSV, tier gating.

## Run
    python -m venv venv && source venv/bin/activate   # Windows: venv\\Scripts\\activate
    pip install -r requirements.txt
    python -m unittest discover -s tests -v
    THREATVIEW_FIXED_NOW=2026-03-02T12:00:00Z python main.py   # demo clock for fixtures
    python main.py                                              # real clock
Open http://localhost:8000. Demo API keys: `demo-u1` (free), `demo-u2` (pro).

## Architecture
- `threatview/ingestors/` - one adapter per feed (fetch + normalize). fixtures (mock), OTX, PhishTank (live, optional).
- `threatview/ingest.py` - idempotent ETL (UNIQUE(source, source_record_id)).
- `threatview/scheduler.py` - hourly job (INGEST_INTERVAL_SECONDS, default 3600).
- `threatview/api/` - REST API; `service.py` tier-aware queries; `reports/pdf.py` ReportLab.
- `threatview/alerts.py` - industry + brand monitoring, dedupe per (user, observation), SendGrid email.

## Endpoints (header `X-API-Key`)
GET /api/stats, /api/iocs?sort=&order=&limit=, /api/search?q=, /api/alerts, /api/export.csv (Pro), /api/report.pdf

## Tiers
Free: last 24h on list/search/export/stats. Pro: full history + CSV + API.

## Feeds
| Feed | Use | Status |
|---|---|---|
| feed_a / feed_b fixtures | offline demo, different schemas (src_ip / origin_address) | mock |
| AlienVault OTX | IP/domain/hash reputation | optional, OTX_API_KEY |
| PhishTank | phishing URLs | optional, PHISHTANK_KEY |

## Env vars
OTX_API_KEY, PHISHTANK_KEY, SENDGRID_API_KEY, MAIL_FROM, PORT, THREATVIEW_DB, INGEST_INTERVAL_SECONDS.

## Limitations
Confidence is source-specific, not a probability. No auto-blocking from a single feed hit. Country geo-enrichment not included for IPs (add GeoLite2). Demo keys are for dev; replace with hashed keys + real auth in production.

## Real-time setup (updated)
Run: `pip install reportlab` then `python main.py` -> http://localhost:8000
Live keyless feeds: Feodo Tracker (botnet C2 IPs), OpenPhish (phishing URLs). Refresh every INGEST_INTERVAL_SECONDS (default 120).
Live lookup of ANY ip/domain/url/hash needs free API keys (set before running, Windows cmd):
  set VT_API_KEY=...        (virustotal.com, free key)
  set OTX_API_KEY=...       (otx.alienvault.com, free key)
  set ABUSEIPDB_KEY=...     (abuseipdb.com, free key, IPs only)
Demo data: set THREATVIEW_DEMO=1
Dashboard updates instantly (Server-Sent Events) on every ingest, search and alert.
