import ipaddress, re
from urllib.parse import urlparse
def classify(value):
    """Return (type, canonical_value) or raise ValueError."""
    v = str(value).strip()
    if not v or len(v) > 2048: raise ValueError("empty/too long")
    try: return "ip", str(ipaddress.ip_address(v))
    except ValueError: pass
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", v): return "hash", v.lower()
    if v.lower().startswith(("http://", "https://")) and urlparse(v).hostname: return "url", v
    if re.fullmatch(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}", v.lower()): return "domain", v.lower()
    raise ValueError(f"invalid indicator: {v[:50]!r}")
def parse_ip(v):
    t, c = classify(v)
    if t != "ip": raise ValueError("not an IP")
    return c
