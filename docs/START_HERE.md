# ThreatView - A Tiered Threat Intelligence Dashboard — student resource pack

ThreatView is a SaaS platform designed to democratize threat intelligence for SMBs. This project involves building an aggregation engine that collects data from open-source feeds (OSINT) and visualizes it through an interactive, real-time dashboard with alerting capabilities.

## What you receive
Small fictional fixtures, implementation contracts, a starter module, and acceptance criteria. This is a starting kit, not a completed application. No services or paid accounts are needed to inspect these resources. All names, logs, addresses, and events are fictional. Dates use UTC.

## Build tasks
Build two feed adapters, normalized IoC store with source provenance, idempotent ingestion, industry alerts, search, tier-aware API and report export. Use a fixed demo clock March 2 2026 12:00 UTC.

## Suggested workflow
1. Read PROJECT_BRIEF.md and RESOURCE_GUIDE.md.
2. Inspect fixture formats and implement the core in starter/core.py.
3. Test the acceptance scenarios before connecting your UI and persistence.
4. Implement the remaining services and document your setup. Optional real integrations need their own configuration and current provider documentation.

## Run the starter check
Python 3.10+; no packages required. From this folder run `python3 -m unittest discover -s tests -v`. The starter deliberately leaves project logic for you; the initial check confirms only fixture loading.

## Completion
Deliver source code, reproducible setup, a working local demo, tests, architecture/threat model, and a report explaining remaining limitations. No instructor material or image files are included.
