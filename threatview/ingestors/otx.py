"""Optional LIVE adapter. Set OTX_API_KEY. Check current docs: https://otx.alienvault.com/api"""
import os
from .base import Ingestor, http_get_json
class OTX(Ingestor):
    name = "otx"
    def fetch(self):
        key = os.environ.get("OTX_API_KEY")
        if not key: return []
        data = http_get_json("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20", {"X-OTX-API-KEY": key})
        out = []
        for p in data.get("results", []):
            for i in p.get("indicators", []):
                if i.get("type") in ("IPv4", "IPv6", "domain", "hostname", "URL", "FileHash-SHA256", "FileHash-MD5"):
                    out.append(dict(pulse=p["id"], ind=i, tags=p.get("tags", []), industries=p.get("industries", []), created=i.get("created")))
        return out
    def normalize(self, r):
        i = r["ind"]
        tags = " ".join(r["tags"]).lower()
        cat = "ransomware" if "ransom" in tags else "phishing" if "phish" in tags else "malware"
        return dict(source_record_id=str(i["id"]), value=i["indicator"], seen_at=(r["created"] or "")[:19] + "Z",
                    confidence=50, industry=(r["industries"] or [None])[0], category=cat, country=None)
