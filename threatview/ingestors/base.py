import json, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
class Ingestor:
    name = "base"
    def fetch(self): raise NotImplementedError
    def normalize(self, rec):
        """-> dict(source_record_id, value, seen_at, confidence, industry, category, country)"""
        raise NotImplementedError
def _open(url, headers=None, timeout=15, retries=2):
    import time
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers or {"User-Agent": "threatview/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r: return r.read()
        except Exception as e:
            last = e; time.sleep(1 + i)
    raise last
def http_get_json(url, headers=None, timeout=15, retries=2): return json.loads(_open(url, headers, timeout, retries))
def http_get_text(url, headers=None, timeout=15, retries=2): return _open(url, headers, timeout, retries).decode("utf-8", "replace")
def load_json(rel): return json.loads((ROOT / rel).read_text(encoding="utf-8"))
