import os
from datetime import datetime, timezone
def now():
    f = os.environ.get("THREATVIEW_FIXED_NOW")  # e.g. 2026-03-02T12:00:00Z for demo
    if f:
        return datetime.fromisoformat(f.replace("Z", "+00:00"))
    return datetime.now(timezone.utc)
def iso(dt): return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
