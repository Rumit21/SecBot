import re
from dataclasses import dataclass

@dataclass
class Intent:
    name: str
    args: dict

def parse_query(q: str) -> Intent:
    """Convert a natural-language question into an intent and its arguments."""
    s = q.lower().strip()
    minutes = None

    # Detect time window
    m = re.search(r'last\s+(\d+)\s*(min|mins|minutes|hour|hours|hr|hrs)', s)
    if m:
        val = int(m.group(1))
        unit = m.group(2)
        minutes = val * (60 if unit.startswith('hour') or unit.startswith('hr') else 1)

    # Match key intents
    if "failed login" in s or ("login" in s and "fail" in s):
        return Intent("failed_logins", {"minutes": minutes})
    if "brute" in s:
        return Intent("brute_force", {"minutes": minutes})
    if "top ip" in s or "top source" in s:
        return Intent("top_ips", {"minutes": minutes})
    if "401" in s or "403" in s:
        return Intent("http_auth_errors", {"minutes": minutes})
    if "sqlmap" in s or "sql injection" in s or "sqli" in s:
        return Intent("sqli", {"minutes": minutes})
    if "port scan" in s or "scan" in s:
        return Intent("port_scan", {"minutes": minutes})
    if "summarize" in s or "summary" in s:
        return Intent("summary", {"minutes": minutes})

    return Intent("help", {})
