import pandas as pd
from datetime import timedelta

def brute_force_candidates(auth: pd.DataFrame, window_min=15, fail_thresh=5):
    """
    Find user+IP pairs showing >= fail_thresh failed logins per minute (rolling).
    Returns a summary DataFrame of suspicious windows.
    """
    if auth.empty:
        return pd.DataFrame(columns=["user","src_ip","window","fail_count"])

    df = auth.copy().sort_values("timestamp")
    df["is_fail"] = (df["action"].eq("login")) & (df["status"].eq("failure"))
    out_rows = []

    # group by user and source IP
    for (user, ip), grp in df.groupby(["user", "src_ip"], dropna=False):
        g = grp.set_index("timestamp").sort_index().resample("1min")["is_fail"].sum().fillna(0)
        # any minute with >= threshold counts as suspicious
        spikes = g[g >= fail_thresh]
        for ts, cnt in spikes.items():
            win = f"{ts.isoformat(timespec='minutes')}±{window_min}m"
            out_rows.append({"user": user, "src_ip": ip, "window": win, "fail_count": int(cnt)})

    return pd.DataFrame(out_rows).sort_values("fail_count", ascending=False).reset_index(drop=True)

def rare_sources(web: pd.DataFrame, top_n=10):
    """Return up to top_n IPs that appear only once in the web log."""
    if web.empty:
        return []
    counts = web["src_ip"].value_counts()
    tail = counts[counts == 1].index.tolist()
    return tail[:top_n]

def port_scan_suspects(fw: pd.DataFrame, distinct_port_thresh=6):
    """
    IPs that hit many distinct destination ports (possible scanning).
    Returns DataFrame with columns: src_ip, distinct_ports.
    """
    if fw.empty:
        return pd.DataFrame(columns=["src_ip","distinct_ports"])
    grp = fw.groupby("src_ip")["dst_port"].nunique().sort_values(ascending=False)
    suspects = grp[grp >= distinct_port_thresh]
    return suspects.reset_index().rename(columns={"dst_port": "distinct_ports"}).reset_index(drop=True)

def http_abuse(web: pd.DataFrame):
    """
    Indicators of HTTP abuse:
    - SQLi (user_agent includes 'sqlmap')
    - Brute-like auth errors on login paths (401/403)
    Returns: (sqli_df, brute_web_df)
    """
    if web.empty:
        return pd.DataFrame(columns=web.columns), pd.DataFrame(columns=web.columns)

    sqli = web[web["user_agent"].str.contains("sqlmap", case=False, na=False)]
    brute = web[(web["path"].str.contains("login", case=False, na=False)) & (web["status_code"].isin([401, 403]))]
    return sqli, brute
