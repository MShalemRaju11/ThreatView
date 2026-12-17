import json
from .base_path import ROOT
def seed_users(conn):
    for u in json.loads((ROOT / "fixtures/users.json").read_text()):
        conn.execute("INSERT OR REPLACE INTO user(id,industry,tier,email,domain,api_key) VALUES(?,?,?,?,?,?)",
            (u["id"], u["industry"], u["tier"], u.get("email"), u.get("domain"), "demo-" + u["id"]))
    conn.commit()
