import json, os, io, logging, queue
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from pathlib import Path
from .. import service, bus
from ..reports.pdf import weekly_report
from ..db import connect
STATIC = Path(__file__).resolve().parents[1] / "static"
def make_handler(conn0):
    path0 = conn0.execute("PRAGMA database_list").fetchone()[2]
    def new_conn(): return connect(path0) if path0 else conn0
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, body, ctype="application/json", extra=None):
            if not isinstance(body, (bytes, str)): body = json.dumps(body)
            if isinstance(body, str): body = body.encode()
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items(): self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)
        def _user(self, q, conn):
            key = self.headers.get("X-API-Key") or q.get("api_key") or ""
            return conn.execute("SELECT * FROM user WHERE api_key=?", (key,)).fetchone() if key else None
        def _events(self):
            sub = bus.subscribe()
            try:
                self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Cache-Control", "no-cache"); self.end_headers()
                self.wfile.write(b"data: {\"type\":\"hello\"}\n\n"); self.wfile.flush()
                while True:
                    try: msg = sub.get(timeout=15); self.wfile.write(f"data: {msg}\n\n".encode())
                    except queue.Empty: self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception: pass
            finally: bus.unsubscribe(sub)
        def do_GET(self):
            u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"): return self._send(200, (STATIC / "index.html").read_bytes(), "text/html")
            if u.path == "/world.json": return self._send(200, (STATIC / "world.json").read_bytes(), "application/json")
            if u.path == "/health": return self._send(200, {"ok": True})
            conn = new_conn()
            try: return self._route(u, q, conn)
            finally:
                if path0: conn.close()
        def _route(self, u, q, conn):
            user = self._user(q, conn)
            if not user: return self._send(401, {"error": "missing/invalid API key"})
            tier = user["tier"]
            try:
                if u.path == "/api/events": return self._events()
                if u.path == "/api/stats": return self._send(200, service.stats(conn, tier, q.get("country")))
                if u.path == "/api/summary": return self._send(200, service.summary(conn, user, q.get("country")))
                if u.path == "/api/iocs": return self._send(200, service.recent_iocs(conn, tier, q.get("limit", 50), q.get("sort", "seen_at"), q.get("order", "desc"), q.get("country")))
                if u.path == "/api/search": return self._send(200, service.full_search(conn, user, q.get("q", "")))
                if u.path == "/api/alerts":
                    rows = [dict(r) for r in conn.execute("SELECT a.created_at,a.reason,i.value,i.type,o.source FROM alert a JOIN observation o ON o.id=a.observation_id JOIN indicator i ON i.id=o.indicator_id WHERE a.user_id=? ORDER BY a.id DESC LIMIT 100", (user["id"],))]
                    return self._send(200, rows)
                if u.path == "/api/export.csv":
                    if tier != "pro": return self._send(403, {"error": "CSV export requires Pro"})
                    return self._send(200, service.to_csv(service.recent_iocs(conn, tier, 500)), "text/csv", {"Content-Disposition": "attachment; filename=iocs.csv"})
                if u.path == "/api/report.pdf":
                    buf = io.BytesIO(); weekly_report(conn, tier, buf)
                    return self._send(200, buf.getvalue(), "application/pdf", {"Content-Disposition": "attachment; filename=weekly_threat_landscape.pdf"})
            except ValueError as e: return self._send(400, {"error": str(e)})
            except Exception as e:
                logging.exception("request failed"); return self._send(500, {"error": "server error: " + str(e)})
            self._send(404, {"error": "not found"})
    return H
def serve(conn, port=None):
    port = int(port or os.environ.get("PORT", 8000))
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(conn)).serve_forever()
