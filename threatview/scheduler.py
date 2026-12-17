import threading, time, logging
from .ingest import ingest_all
from .clock import now, iso
from . import providers as prov, bus
log = logging.getLogger("threatview.scheduler")
def recheck_watchlist(conn, max_items=4):
    """Re-query live providers for the oldest-checked watchlist items; new detections create alerts + push to dashboards."""
    from .service import full_search
    plist = prov.configured()
    if not plist: return 0
    n = 0
    for w in conn.execute("SELECT * FROM watch ORDER BY COALESCE(last_check,'') LIMIT ?", (max_items,)).fetchall():
        u = conn.execute("SELECT * FROM user WHERE id=?", (w["user_id"],)).fetchone()
        if not u: continue
        try: full_search(conn, u, w["value"], plist); n += 1
        except Exception: log.exception("watch recheck failed")
        conn.execute("UPDATE watch SET last_check=? WHERE user_id=? AND type=? AND value=?", (iso(now()), w["user_id"], w["type"], w["value"])); conn.commit()
    return n
def start(db_path, ingestors, interval_seconds=120):
    from .db import connect
    def loop():
        conn = connect(db_path)
        while True:
            try: log.info("ingest: %s", ingest_all(conn, ingestors))
            except Exception: log.exception("ingest cycle failed")
            try: recheck_watchlist(conn)
            except Exception: log.exception("watchlist cycle failed")
            time.sleep(interval_seconds)
    t = threading.Thread(target=loop, daemon=True); t.start(); return t
