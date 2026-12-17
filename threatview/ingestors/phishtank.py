"""Optional LIVE adapter for PhishTank (needs app key; check current docs https://phishtank.org/developer_info.php)."""
import os, json, urllib.request, gzip
from .base import Ingestor
class PhishTank(Ingestor):
    name = "phishtank"
    def fetch(self):
        key = os.environ.get("PHISHTANK_KEY")
        url = f"http://data.phishtank.com/data/{key}/online-valid.json.gz" if key else None
        if not url: return []
        req = urllib.request.Request(url, headers={"User-Agent": "phishtank/threatview"})
        with urllib.request.urlopen(req, timeout=30) as r: return json.loads(gzip.decompress(r.read()))[:500]
    def normalize(self, r):
        return dict(source_record_id=str(r["phish_id"]), value=r["url"], seen_at=r["submission_time"][:19].replace("+00:00", "") + "Z",
                    confidence=80 if r.get("verified") == "yes" else 40, industry=r.get("target"), category="phishing", country=None)
