import os, unittest, tempfile
os.environ["THREATVIEW_FIXED_NOW"] = "2026-03-02T12:00:00Z"
from threatview.db import connect
from threatview.seed import seed_users
from threatview.ingest import ingest_all
from threatview.ingestors.fixtures import FeedA, FeedB
from threatview import service
class T(unittest.TestCase):
    def setUp(self):
        self.c = connect(":memory:"); seed_users(self.c); self.ing = [FeedA(), FeedB()]; ingest_all(self.c, self.ing)
    def count(self, t): return self.c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    def test_idempotent(self):
        a = (self.count("observation"), self.count("alert")); ingest_all(self.c, self.ing)
        self.assertEqual(a, (self.count("observation"), self.count("alert")))
    def test_merge_keeps_sources(self):
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM indicator WHERE value='192.0.2.8'").fetchone()[0], 1)
        r = service.search(self.c, "pro", "192.0.2.8"); self.assertEqual(r["sources"], ["feed_a", "feed_b"])
    def test_free_24h(self):
        vals = {r["value"] for r in service.recent_iocs(self.c, "free")}
        self.assertNotIn("203.0.113.77", vals); self.assertIn("192.0.2.8", vals)
        self.assertTrue(service.search(self.c, "pro", "203.0.113.77")["found"])
        self.assertFalse(service.search(self.c, "free", "203.0.113.77")["found"])
    def test_live_search_updates_everything(self):
        from threatview import bus
        q = bus.subscribe()
        fake = [("virustotal", lambda t, v: dict(provider="virustotal", ok=True, flagged=True, score=80, summary="12 malicious", country="DE", category="trojan", industry=None, link=None, error=None))]
        u = self.c.execute("SELECT * FROM user WHERE id='u2'").fetchone()
        before = service.summary(self.c, u)["total"]
        r = service.full_search(self.c, u, "8.8.4.4", fake)
        self.assertEqual(r["verdict"], "malicious"); self.assertTrue(r["found"])
        self.assertEqual(service.summary(self.c, u)["total"], before + 1)
        self.assertIn("DE", {x["k"] for x in service.stats(self.c, "pro")["by_country"]})
        self.assertGreaterEqual(self.c.execute("SELECT COUNT(*) FROM alert WHERE user_id='u2' AND reason LIKE '%your search%'").fetchone()[0], 1)
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM watch WHERE value='8.8.4.4'").fetchone()[0], 1)
        self.assertFalse(q.empty())
    def test_watchlist_alert_on_new_feed_hit(self):
        from threatview.ingest import store
        u = self.c.execute("SELECT * FROM user WHERE id='u2'").fetchone()
        service.full_search(self.c, u, "9.9.9.9", [])
        store(self.c, "feed_x", dict(source_record_id="x1", value="9.9.9.9", seen_at=None, confidence=70, industry=None, category="botnet", country="US"))
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM alert WHERE user_id='u2' AND reason LIKE 'watchlist%'").fetchone()[0], 1)
    def test_domain_and_hash_and_url(self):
        u = self.c.execute("SELECT * FROM user WHERE id='u2'").fetchone()
        for v, ty in [("evil-login.example-hospital.com", "domain"), ("44D88612FEA8A8F36DE82E1278ABB02F", "hash"), ("http://x.test/a", "url")]:
            self.assertEqual(service.full_search(self.c, u, v, [])["indicator"]["type"], ty)
    def test_malformed_ip(self):
        for bad in ["999.1.1.1", "", "1.2.3", "<script>"]:
            with self.assertRaises(ValueError): service.search(self.c, "pro", bad)
    def test_alert_dedupe(self):
        n = self.c.execute("SELECT COUNT(*) FROM (SELECT user_id,observation_id FROM alert GROUP BY 1,2 HAVING COUNT(*)>1)").fetchone()[0]
        self.assertEqual(n, 0); self.assertGreater(self.count("alert"), 0)
    def test_pdf(self):
        from threatview.reports.pdf import weekly_report
        p = tempfile.mktemp(suffix=".pdf"); weekly_report(self.c, "pro", p); self.assertGreater(os.path.getsize(p), 500)
if __name__ == "__main__": unittest.main()
