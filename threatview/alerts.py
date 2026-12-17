import os, logging, json, urllib.request
from .clock import now, iso
log = logging.getLogger("threatview.alerts")
def send_email(to, subject, body):
    key = os.environ.get("SENDGRID_API_KEY")
    if not key or not to:
        log.info("[email-stub] to=%s subject=%s", to, subject); return
    payload = {"personalizations": [{"to": [{"email": to}]}], "from": {"email": os.environ.get("MAIL_FROM", "alerts@example.com")},
               "subject": subject, "content": [{"type": "text/plain", "value": body}]}
    req = urllib.request.Request("https://api.sendgrid.com/v3/mail/send", json.dumps(payload).encode(),
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try: urllib.request.urlopen(req, timeout=10)
    except Exception as e: log.error("sendgrid failed: %s", type(e).__name__)
def add_alert(conn, user, o, reason):
    cur = conn.execute("INSERT OR IGNORE INTO alert(user_id,observation_id,created_at,reason) VALUES(?,?,?,?)", (user["id"], o["id"], iso(now()), reason))
    if cur.rowcount:
        send_email(user["email"], f"ThreatView alert: {o['value']}", f"{reason}\nIndicator: {o['value']} ({o['type']})\nSource: {o['source']}\nReview before blocking; a feed hit alone is not proof.")
    return cur.rowcount
def evaluate_alerts(conn, obs_id):
    o = conn.execute("SELECT o.*, i.value, i.type FROM observation o JOIN indicator i ON i.id=o.indicator_id WHERE o.id=?", (obs_id,)).fetchone()
    watched = {r["user_id"] for r in conn.execute("SELECT user_id FROM watch WHERE type=? AND value=?", (o["type"], o["value"]))}
    for u in conn.execute("SELECT * FROM user").fetchall():
        reasons = []
        if o["industry"] and u["industry"] and o["industry"].lower() == u["industry"].lower(): reasons.append(f"industry match: {o['industry']}")
        if u["domain"] and o["type"] in ("url", "domain") and u["domain"].lower() in o["value"].lower(): reasons.append(f"brand monitoring: {u['domain']}")
        if u["id"] in watched: reasons.append("watchlist hit (you searched this indicator)")
        if reasons: add_alert(conn, u, o, "; ".join(reasons))
