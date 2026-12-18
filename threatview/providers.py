"""LIVE lookups for ANY ip / domain / url / hash. Each provider needs its own (free) API key from env:
  VT_API_KEY (VirusTotal: ip, domain, url, hash)   OTX_API_KEY (AlienVault OTX: all)   ABUSEIPDB_KEY (AbuseIPDB: ip)
Every provider returns the same shape so the dashboard can treat them alike."""
import os, json, base64, urllib.request, urllib.error
from urllib.parse import quote
def _key(env):
    k = (os.environ.get(env) or "").strip().strip('"').strip("'")
    if not k: raise RuntimeError(env + " not set")
    return k
def _get(url, headers, timeout=8):
    req = urllib.request.Request(url, headers=dict(headers, **{"User-Agent": "threatview/1.0"}))
    with urllib.request.urlopen(req, timeout=timeout) as r: return json.load(r)
def _res(provider, **kw):
    d = dict(provider=provider, ok=True, flagged=False, score=0, summary="", country=None, category=None, industry=None, link=None, error=None)
    d.update(kw); return d
def virustotal(typ, value):
    key = _key("VT_API_KEY")
    path = {"ip": "ip_addresses/" + value, "domain": "domains/" + value, "hash": "files/" + value,
            "url": "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")}[typ]
    gui = {"ip": "ip-address/" + value, "domain": "domain/" + value, "hash": "file/" + value, "url": "url/" + path.split("/")[1]}[typ]
    r = _res("virustotal", link="https://www.virustotal.com/gui/" + gui)
    try: a = _get("https://www.virustotal.com/api/v3/" + path, {"x-apikey": key})["data"]["attributes"]
    except urllib.error.HTTPError as e:
        if e.code == 404: r["summary"] = "Not seen by VirusTotal"; return r
        raise
    st = a.get("last_analysis_stats", {}); mal, sus = st.get("malicious", 0), st.get("suspicious", 0); tot = sum(st.values()) or 1
    r.update(flagged=(mal + sus) > 0, score=round(100 * (mal + sus * 0.5) / tot), summary=f"{mal} malicious / {sus} suspicious of {tot} engines",
             country=a.get("country"), category=((a.get("popular_threat_classification") or {}).get("suggested_threat_label") or ("malware" if mal else None)))
    return r
def otx(typ, value):
    key = _key("OTX_API_KEY")
    t = {"ip": "IPv6" if ":" in value else "IPv4", "domain": "domain", "hash": "file", "url": "url"}[typ]
    d = _get(f"https://otx.alienvault.com/api/v1/indicators/{t}/{quote(value, safe='')}/general", {"X-OTX-API-KEY": key})
    pi = d.get("pulse_info") or {}; n = pi.get("count", 0); pulses = pi.get("pulses") or []
    tags = " ".join(" ".join(p.get("tags", [])) for p in pulses).lower()
    inds = [i for p in pulses for i in (p.get("industries") or [])]
    r = _res("otx", link=f"https://otx.alienvault.com/indicator/{t.lower().replace('ipv4','ip').replace('ipv6','ip')}/{quote(value, safe='')}")
    val = d.get("validation") or []
    good = any(("whitelist" in str(v.get("source", "")).lower() or "false" in str(v.get("source", "")).lower() or "whitelist" in str(v.get("message", "")).lower()) for v in val if isinstance(v, dict))
    if good:
        r.update(flagged=False, score=0, summary=f"{n} OTX pulse(s) but indicator is whitelisted/known-good", country=d.get("country_code"))
        return r
    r.update(flagged=n > 0, score=min(90, 20 + 5 * n) if n else 0, summary=f"{n} OTX threat pulse(s)",
             country=d.get("country_code"), industry=inds[0] if inds else None,
             category=("ransomware" if "ransom" in tags else "phishing" if "phish" in tags else "malware") if n else None)
    return r
def abuseipdb(typ, value):
    if typ != "ip": return None
    d = _get("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" + quote(value), {"Key": _key("ABUSEIPDB_KEY"), "Accept": "application/json"})["data"]
    s = d.get("abuseConfidenceScore", 0); r = _res("abuseipdb", link="https://www.abuseipdb.com/check/" + value)
    r.update(flagged=s > 0, score=s, summary=f"abuse confidence {s}% from {d.get('totalReports', 0)} report(s)", country=d.get("countryCode"), category="abuse" if s else None)
    return r
ALL = [("virustotal", "VT_API_KEY", virustotal), ("otx", "OTX_API_KEY", otx), ("abuseipdb", "ABUSEIPDB_KEY", abuseipdb)]
def configured(): return [(n, f) for n, env, f in ALL if os.environ.get(env)]
def status(): return [dict(name=n, enabled=bool(os.environ.get(env)), env=env) for n, env, f in ALL]
