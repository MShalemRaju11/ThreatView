"""LIVE, keyless: OpenPhish community feed of active phishing URLs (plain text, one URL per line)."""
from .base import Ingestor, http_get_text
URL = "https://openphish.com/feed.txt"
class OpenPhish(Ingestor):
    name = "openphish"
    def fetch(self): return [l.strip() for l in http_get_text(URL).splitlines() if l.strip().lower().startswith(("http://", "https://"))][:1000]
    def normalize(self, url):
        return dict(source_record_id=url, value=url, seen_at=None, confidence=75, industry=None, category="phishing", country=None)
