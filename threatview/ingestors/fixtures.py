from datetime import timedelta
from .base import Ingestor, load_json
from ..clock import now, iso
def _rel(i): return iso(now() - timedelta(hours=1 + 5 * i))
class FeedA(Ingestor):
    name = "feed_a"
    def fetch(self): return load_json("fixtures/feed_a.json")
    def normalize(self, r):
        return dict(source_record_id=r["id"], value=r["src_ip"], seen_at=_rel(int(r.get("age_idx", 0))), confidence=r.get("confidence"),
                    industry=r.get("industry"), category=r.get("category", "malware"), country=r.get("country"))
class FeedB(Ingestor):
    name = "feed_b"
    def fetch(self): return load_json("fixtures/feed_b.json")
    def normalize(self, r):
        return dict(source_record_id=r["id"], value=r["origin_address"], seen_at=_rel(int(r.get("age_idx", 0))), confidence=r.get("confidence"),
                    industry=r.get("sector"), category=r.get("category", "malware"), country=r.get("country"))
