import pandas as pd
from pathlib import Path

def load_logs(data_dir="data"):
    """
    Load all CSV log files (auth, web, firewall) as DataFrames.
    Returns a dict: {"auth": df_auth, "web": df_web, "fw": df_fw}
    """
    p = Path(data_dir)
    auth = pd.read_csv(p / "auth_log.csv", parse_dates=["timestamp"])
    web  = pd.read_csv(p / "web_log.csv",  parse_dates=["timestamp"])
    fw   = pd.read_csv(p / "firewall_log.csv", parse_dates=["timestamp"])
    return {"auth": auth, "web": web, "fw": fw}
