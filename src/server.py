from flask import Flask, request, jsonify
from log_loader import load_logs
from query_parser import parse_query
import analytics, rules

app = Flask(__name__)

# Load once at startup
logs = load_logs("data")
auth, web, fw = logs["auth"], logs["web"], logs["fw"]

def run_intent(intent):
    m = intent.args.get("minutes")
    if intent.name == "failed_logins":
        return analytics.failed_logins(auth, m).to_dict(orient="records")
    if intent.name == "top_ips":
        return analytics.top_ips(web, m).to_dict(orient="records")
    if intent.name == "http_auth_errors":
        return analytics.http_auth_errors(web, m).to_dict(orient="records")
    if intent.name == "sqli":
        return analytics.sqli(web, m).tail(50).to_dict(orient="records")
    if intent.name == "port_scan":
        return analytics.port_scan(fw, m).to_dict(orient="records")
    if intent.name == "brute_force":
        return rules.brute_force_candidates(auth, fail_thresh=5).to_dict(orient="records")
    return {"help": "Try queries like: failed logins last 1 hour, port scan suspects, 401 errors last 30 mins, sqlmap activity"}

@app.post("/query")
def query():
    data = request.get_json(silent=True) or {}
    q = data.get("q", "")
    intent = parse_query(q)
    res = run_intent(intent)
    return jsonify({"intent": intent.name, "args": intent.args, "result": res})

@app.get("/health")
def health():
    return {"ok": True}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
