import pandas as pd
from datetime import timedelta

def restrict_time(df: pd.DataFrame, minutes):
    """Filter DataFrame to the last N minutes if specified."""
    if not minutes:
        return df
    end = df["timestamp"].max()
    start = end - timedelta(minutes=minutes)
    return df[(df["timestamp"] >= start) & (df["timestamp"] <= end)]

def failed_logins(auth, minutes=None):
    """Show top failed login attempts by user and source IP."""
    df = restrict_time(auth, minutes)
    out = (
        df[(df["action"] == "login") & (df["status"] == "failure")]
        .groupby(["src_ip", "user"])
        .size()
        .reset_index(name="failures")
        .sort_values("failures", ascending=False)
        .head(20)
    )
    return out

def top_ips(web, minutes=None):
    """Top source IPs hitting the web server."""
    df = restrict_time(web, minutes)
    out = (
        df.groupby("src_ip")
        .size()
        .reset_index(name="hits")
        .sort_values("hits", ascending=False)
        .head(20)
    )
    return out

def http_auth_errors(web, minutes=None):
    """401/403 authentication error sources."""
    df = restrict_time(web, minutes)
    out = (
        df[df["status_code"].isin([401, 403])]
        .groupby(["src_ip", "path", "status_code"])
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
        .head(20)
    )
    return out

def sqli(web, minutes=None):
    """Detect SQL injection attempts (sqlmap or suspicious agents)."""
    df = restrict_time(web, minutes)
    out = df[df["user_agent"].str.contains("sqlmap", case=False, na=False)]
    return out.sort_values("timestamp").tail(20)

def port_scan(fw, minutes=None):
    """Detect sources hitting multiple distinct ports (possible scan)."""
    df = restrict_time(fw, minutes)
    agg = (
        df.groupby(["src_ip"])["dst_port"]
        .nunique()
        .reset_index(name="distinct_ports")
        .sort_values("distinct_ports", ascending=False)
        .head(20)
    )
    return agg
