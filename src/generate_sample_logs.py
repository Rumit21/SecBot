import os
import random
import pandas as pd
import numpy as np
from datetime import datetime, timedelta

# Ensure data directory exists
os.makedirs('data', exist_ok=True)
now = datetime.now()

# -------- AUTH LOG --------
users = ["rumit", "alice", "bob", "svc-backup", "john"]
ips = ["192.168.1." + str(i) for i in range(10, 50)] + [
    "45.83.12.9", "103.24.55.8", "77.13.5.22"
]
rows = []
t = now - timedelta(hours=24)

for i in range(6000):
    t += timedelta(seconds=random.randint(5, 30))
    user = random.choice(users)
    ip = random.choice(ips)
    action = random.choice(["login", "logout", "sudo", "password_change"])
    status = random.choices(["success", "failure"], [0.75, 0.25])[0]

    # inject a brute-force burst on 'rumit'
    if 2000 < i < 2100:
        user = "rumit"
        action = "login"
        status = "failure"
        ip = "103.24.55.8"

    rows.append([t.isoformat(timespec='seconds'), user, ip, action, status])

auth_df = pd.DataFrame(rows, columns=["timestamp", "user", "src_ip", "action", "status"])
auth_df.to_csv("data/auth_log.csv", index=False)

# -------- WEB LOG --------
paths = ["/", "/login", "/admin", "/wp-login.php", "/api/v1/auth", "/search", "/dashboard"]
codes = [200, 200, 404, 401, 403, 500]
web_rows = []
t = now - timedelta(hours=24)

for i in range(8000):
    t += timedelta(seconds=random.randint(2, 10))
    ip = random.choice(ips)
    path = random.choice(paths)
    code = random.choice(codes)
    ua = random.choice([
        "Mozilla/5.0",
        "curl/7.79",
        "python-requests/2.31",
        "sqlmap/1.7",
        "Go-http-client/1.1"
    ])
    web_rows.append([t.isoformat(timespec='seconds'), ip, path, code, ua])

web_df = pd.DataFrame(web_rows, columns=["timestamp", "src_ip", "path", "status_code", "user_agent"])
web_df.to_csv("data/web_log.csv", index=False)

# -------- FIREWALL LOG --------
acts = ["ALLOW", "DROP", "REJECT"]
ports = [22, 80, 443, 3389, 445, 8080, 3306]
fw_rows = []
t = now - timedelta(hours=24)

for i in range(5000):
    t += timedelta(seconds=random.randint(3, 12))
    src = ".".join(map(str, [random.randint(1, 255) for _ in range(4)]))
    dst = "192.168.1." + str(random.randint(10, 30))
    port = random.choice(ports)
    action = random.choices(acts, [0.7, 0.2, 0.1])[0]

    # inject suspicious scan
    if 3000 < i < 3200:
        src = "45.83.12.9"
        action = "DROP"
        port = random.choice(ports)

    fw_rows.append([t.isoformat(timespec='seconds'), src, dst, port, action])

fw_df = pd.DataFrame(fw_rows, columns=["timestamp", "src_ip", "dst_ip", "dst_port", "action"])
fw_df.to_csv("data/firewall_log.csv", index=False)

print("[+] Sample logs written under data/: auth_log.csv, web_log.csv, firewall_log.csv")

