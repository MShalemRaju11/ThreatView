from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
from .clock import now, iso
from .models import classify
from . import providers as prov, bus
from .ingest import store
from .alerts import add_alert
from .db import get_meta
def window_start(tier):
    return iso(now() - timedelta(hours=24)) if tier == "free" else "0000"
def _where(tier, extra=""):
    return "o.seen_at >= ? AND o.seen_at <= ?" + extra
def recent_iocs(conn, tier, limit=50, sort="seen_at", order="desc", country=None):
    sort = sort if sort in ("seen_at", "confidence", "value", "category", "source", "country", "industry", "type") else "seen_at"
    order = "ASC" if order == "asc" else "DESC"
    col = {"value": "i.value", "type": "i.type"}.get(sort, "o." + sort)
    q = f"""SELECT i.type,i.value,o.source,o.seen_at,o.confidence,o.industry,o.category,o.country FROM observation o
            JOIN indicator i ON i.id=o.indicator_id WHERE {_where(tier)}{" AND o.country=?" if country else ""} ORDER BY {col} {order}, o.id DESC LIMIT ?"""
    args = (window_start(tier), iso(now())) + ((country.upper(),) if country else ()) + (min(int(limit), 500),)
    return [dict(r) for r in conn.execute(q, args)]
def search(conn, tier, value):
    typ, val = classify(value)
    q = """SELECT i.type,i.value,o.source,o.seen_at,o.confidence,o.industry,o.category,o.country FROM observation o
           JOIN indicator i ON i.id=o.indicator_id WHERE i.type=? AND i.value=? AND """ + _where(tier) + " ORDER BY o.seen_at DESC"
    rows = [dict(r) for r in conn.execute(q, (typ, val, window_start(tier), iso(now())))]
    return dict(indicator=dict(type=typ, value=val), found=bool(rows), sources=sorted({r["source"] for r in rows}), observations=rows)
def related(conn, tier, typ, val):
    """Domain -> URLs on that host seen in feeds; URL -> its host domain observations."""
    out = []
    if typ == "domain":
        q = f"""SELECT i.type,i.value,o.source,o.seen_at,o.category FROM observation o JOIN indicator i ON i.id=o.indicator_id
                WHERE i.type='url' AND (i.value LIKE ? OR i.value LIKE ?) AND {_where(tier)} ORDER BY o.seen_at DESC LIMIT 20"""
        out = [dict(r) for r in conn.execute(q, (f"%://{val}/%", f"%://{val}", window_start(tier), iso(now())))]
    return out
def full_search(conn, user, value, provider_list=None):
    """Local feeds + LIVE providers. Flagged live results are stored, alerted, watch-listed and broadcast to all dashboards."""
    typ, val = classify(value); tier = user["tier"]
    res = search(conn, tier, val); res["related"] = related(conn, tier, typ, val)
    plist = prov.configured() if provider_list is None else provider_list
    def run(p):
        name, fn = p
        try: return fn(typ, val)
        except Exception as e: return dict(provider=name, ok=False, flagged=False, score=0, summary="lookup failed: " + str(e)[:120], error=type(e).__name__)
    with ThreadPoolExecutor(max_workers=4) as ex: live = [r for r in ex.map(run, plist) if r]
    ts = iso(now())
    for r in live:
        if r.get("ok") and r.get("flagged"):
            _, oid = store(conn, r["provider"], dict(source_record_id=val, value=val, seen_at=ts, confidence=r["score"], industry=r.get("industry"),
                                                       category=r.get("category"), country=r.get("country")), ts)
            o = conn.execute("SELECT o.*, i.value, i.type FROM observation o JOIN indicator i ON i.id=o.indicator_id WHERE o.id=?", (oid,)).fetchone()
            add_alert(conn, user, o, f"your search flagged by {r['provider']}: {r['summary']}")
    conn.execute("INSERT OR IGNORE INTO watch(user_id,type,value,added_at) VALUES(?,?,?,?)", (user["id"], typ, val, ts)); conn.commit()
    res = dict(res, **search(conn, tier, val), related=res["related"], live=live, live_providers=[p[0] for p in plist])
    flagged = [r for r in live if r.get("flagged")]
    top = max([r["score"] for r in flagged] + [max([o["confidence"] or 0 for o in res["observations"]] or [0])])
    if flagged or res["found"]: verdict = "malicious" if top >= 50 else "suspicious"
    elif any(r.get("ok") for r in live): verdict = "clean"
    else: verdict = "unknown"
    res["verdict"] = verdict; res["score"] = top
    bus.publish("update", reason="search", value=val)
    return res
def stats(conn, tier, country=None):
    a, b = window_start(tier), iso(now())
    cf = " AND o.country=?" if country else ""; ca = (country.upper(),) if country else ()
    def grp(col): return [dict(r) for r in conn.execute(f"SELECT COALESCE(o.{col},'unknown') k, COUNT(*) n FROM observation o WHERE o.seen_at>=? AND o.seen_at<=?{cf} GROUP BY k ORDER BY n DESC", (a, b) + ca)]
    trend = [dict(r) for r in conn.execute(f"SELECT substr(o.seen_at,1,10) day, COALESCE(o.category,'unknown') category, COUNT(*) n FROM observation o WHERE o.seen_at>=? AND o.seen_at<=?{cf} GROUP BY day,category ORDER BY day", (a, b) + ca)]
    ct = [dict(r) for r in conn.execute("SELECT o.country k, i.type t, COUNT(*) n FROM observation o JOIN indicator i ON i.id=o.indicator_id WHERE o.seen_at>=? AND o.seen_at<=? AND o.country IS NOT NULL GROUP BY o.country,i.type", (a, b))]
    tc = [dict(r) for r in conn.execute(f"SELECT i.type t, COALESCE(o.category,'unknown') c, COUNT(*) n FROM observation o JOIN indicator i ON i.id=o.indicator_id WHERE o.seen_at>=? AND o.seen_at<=?{cf} GROUP BY i.type,c", (a, b) + ca)]
    return dict(by_country=grp("country"), by_category=grp("category"), by_industry=grp("industry"), trend=trend, by_country_type=ct, by_type_category=tc)
def summary(conn, user, country=None):
    import json
    tier = user["tier"]; a, b = window_start(tier), iso(now())
    cf = " AND o.country=?" if country else ""
    r = conn.execute(f"SELECT COUNT(*) n, COUNT(DISTINCT indicator_id) u FROM observation o WHERE o.seen_at>=? AND o.seen_at<=?{cf}", (a, b) + ((country.upper(),) if country else ())).fetchone()
    srcs = []
    for m in conn.execute("SELECT k,v FROM meta WHERE k LIKE 'src:%'"):
        d = json.loads(m["v"]); d["name"] = m["k"][4:]; srcs.append(d)
    nal = conn.execute("SELECT COUNT(*) FROM alert WHERE user_id=?", (user["id"],)).fetchone()[0]
    nw = conn.execute("SELECT COUNT(*) FROM watch WHERE user_id=?", (user["id"],)).fetchone()[0]
    return dict(total=r["n"], unique=r["u"], last_ingest=get_meta(conn, "last_ingest"), tier=tier, server_time=b, sources=srcs,
                providers=prov.status(), alerts=nal, watching=nw)
def to_csv(rows):
    import csv, io
    s = io.StringIO()
    if rows:
        w = csv.DictWriter(s, fieldnames=rows[0].keys()); w.writeheader()
        for r in rows:
            w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in r.items()})
    return s.getvalue()
