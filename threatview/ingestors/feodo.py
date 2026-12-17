"""LIVE, keyless: abuse.ch Feodo Tracker botnet C2 IPs (real country, malware family, dates)."""
from .base import Ingestor, http_get_json
from ..clock import now, iso
URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
class Feodo(Ingestor):
    name = "feodo"
    def fetch(self): return http_get_json(URL, {"User-Agent": "threatview/1.0"})
    def normalize(self, r):
        online = r.get("status") == "online"; last = r.get("last_online")
        seen = iso(now()) if online or not last else last + "T00:00:00Z"
        return dict(source_record_id=f"{r['ip_address']}:{r.get('port')}", value=r["ip_address"], seen_at=seen,
                    confidence=90 if online else 60, industry=None, category=(r.get("malware") or "malware").lower(), country=(r.get("country") or None))
