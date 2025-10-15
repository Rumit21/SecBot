import sys
import pandas as pd
from tabulate import tabulate
from log_loader import load_logs
from query_parser import parse_query
import analytics
import rules
from summarizer import textrank_summarize

BANNER = """
🛡️  SecBot — Incident Response Assistant
Type 'help' for examples, 'quit' to exit.
"""

HELP = """
Examples:
  - failed logins last 1 hour
  - brute force attempts
  - top source IPs
  - 401 errors last 30 mins
  - sqlmap activity
  - port scan suspects
  - summary
"""

def main():
    logs = load_logs("data")
    auth, web, fw = logs["auth"], logs["web"], logs["fw"]
    print(BANNER)

    while True:
        try:
            q = input("secbot> ").strip()
        except EOFError:
            break

        if not q:
            continue
        if q.lower() in ("quit", "exit", "q"):
            break
        if q.lower() == "help":
            print(HELP)
            continue

        intent = parse_query(q)

        if intent.name == "failed_logins":
            df = analytics.failed_logins(auth, intent.args.get("minutes"))
            print(tabulate(df, headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "brute_force":
            df = rules.brute_force_candidates(auth, window_min=15, fail_thresh=5)
            if df.empty:
                print("No brute force candidates found.")
            else:
                print(tabulate(df.head(20), headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "top_ips":
            df = analytics.top_ips(web, intent.args.get("minutes"))
            print(tabulate(df, headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "http_auth_errors":
            df = analytics.http_auth_errors(web, intent.args.get("minutes"))
            print(tabulate(df, headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "sqli":
            df = analytics.sqli(web, intent.args.get("minutes"))
            print(tabulate(df.tail(20), headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "port_scan":
            df = analytics.port_scan(fw, intent.args.get("minutes"))
            print(tabulate(df, headers="keys", tablefmt="github", showindex=False))

        elif intent.name == "summary":
            # Build a brief incident summary
            sqli, brute_web = rules.http_abuse(web)
            brute_auth = rules.brute_force_candidates(auth, fail_thresh=5)
            scans = rules.port_scan_suspects(fw)
            points = []
            if not sqli.empty:
                points.append(f"Detected {len(sqli)} requests with sqlmap user-agent.")
            if not brute_web.empty:
                points.append(f"{brute_web['src_ip'].nunique()} IPs triggered 401/403 on login endpoints.")
            if not brute_auth.empty:
                points.append(f"{len(brute_auth)} brute-force windows in auth logs (failures >= 5/min).")
            if not scans.empty:
                points.append(f"{len(scans)} scanning sources with >= 6 distinct ports.")
            text = " ".join(points) if points else "No notable events detected."
            for s in textrank_summarize(text, top_k=3):
                print("-", s)

        else:
            print("I didn't understand. Try:\n", HELP)

if __name__ == "__main__":
    main()
