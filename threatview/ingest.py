import logging, json
from .clock import now, iso
from .models import classify
from .alerts import evaluate_alerts
from .db import set_meta
from . import bus
log = logging.getLogger("threatview.ingest")
def store(conn, source, n, ts=None):
    """Insert-or-refresh one observation. Returns (is_new, observation_id). seen_at=None keeps the first-seen time."""
    ts = ts or iso(now())
    typ, val = classify(n["value"])
    conf = n.get("confidence")
    if conf is not None and not 0 <= int(conf) <= 100: raise ValueError("confidence")
    conn.execute("INSERT OR IGNORE INTO indicator(type,value) VALUES(?,?)", (typ, val))
    iid = conn.execute("SELECT id FROM indicator WHERE type=? AND value=?", (typ, val)).fetchone()[0]
    srid = str(n["source_record_id"])
    cur = conn.execute("INSERT OR IGNORE INTO observation(source,source_record_id,indicator_id,seen_at,ingested_at,confidence,industry,category,country) VALUES(?,?,?,?,?,?,?,?,?)",
        (source, srid, iid, n.get("seen_at") or ts, ts, conf, n.get("industry"), n.get("category"), n.get("country")))
    if cur.rowcount:
        evaluate_alerts(conn, cur.lastrowid); return True, cur.lastrowid
    conn.execute("UPDATE observation SET seen_at=COALESCE(?,seen_at),ingested_at=?,confidence=?,industry=COALESCE(?,industry),category=COALESCE(?,category),country=COALESCE(?,country) WHERE source=? AND source_record_id=?",
        (n.get("seen_at"), ts, conf, n.get("industry"), n.get("category"), n.get("country"), source, srid))
    oid = conn.execute("SELECT id FROM observation WHERE source=? AND source_record_id=?", (source, srid)).fetchone()[0]
    return False, oid
def ingest(conn, ingestor):
    stats = dict(new=0, duplicate=0, rejected=0)
    try: records = ingestor.fetch()
    except Exception as e:
        log.error("fetch failed for %s: %s", ingestor.name, type(e).__name__)
        set_meta(conn, "src:" + ingestor.name, json.dumps(dict(at=iso(now()), ok=False, error=type(e).__name__)))
        return dict(stats, error=True)
    ts = iso(now())
    for rec in records:
        try:
            n = ingestor.normalize(rec); is_new, _ = store(conn, ingestor.name, n, ts)
        except Exception:
            stats["rejected"] += 1; continue
        stats["new" if is_new else "duplicate"] += 1
    conn.commit()
    set_meta(conn, "src:" + ingestor.name, json.dumps(dict(at=ts, ok=True, new=stats["new"], total=len(records))))
    return stats
def ingest_all(conn, ingestors):
    out = {i.name: ingest(conn, i) for i in ingestors}
    set_meta(conn, "last_ingest", iso(now()))
    bus.publish("update", reason="ingest")
    return out
