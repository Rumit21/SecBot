Create it in your root directory:

nano README.md

#SecBot — AI-Assisted Security Operations Chatbot

#Overview
SecBot is an intelligent assistant designed for cybersecurity analysts to query logs, detect anomalies, and summarize security incidents using Python and lightweight AI logic.

It parses natural language queries (e.g., *“failed logins last 1 hour”*) and runs corresponding analytics across simulated **auth**, **web**, and **firewall** logs.

---

Features
- Natural Language Querying – Analyze security events via simple text commands  
- Threat Detection Modules
  - Brute force & failed login detection
  - SQL Injection & suspicious user-agent analysis
  - Port scan detection via network activity correlation
-  AI-based Summarization– TextRank summarizer for concise incident reports  
- REST API– Query incidents through Flask API for easy SOC integration  
-  Data Simulation– Realistic log generation (auth, web, firewall)

---

#Installation
bash
git clone https://github.com/<yourusername>/SecBot.git
cd SecBot
py -3.11 -m venv venv
source venv/Scripts/activate  # (Windows)
pip install -r requirements.txt
python src/generate_sample_logs.py

Usage

Run the CLI:

python src/secbot.py


Example queries:

failed logins last 1 hour
port scan suspects
sqlmap activity
summary


Run the API:

python src/server.py


Then:

curl -X POST -H "Content-Type: application/json" \
-d '{"q": "failed logins last 1 hour"}' http://127.0.0.1:5001/query

Project Structure
src/
 ├── analytics.py
 ├── generate_sample_logs.py
 ├── log_loader.py
 ├── query_parser.py
 ├── rules.py
 ├── secbot.py
 ├── summarizer.py
 └── server.py
data/
 ├── auth_log.csv
 ├── web_log.csv
 └── firewall_log.csv

Tech Stack

Python 3.11

Flask, Pandas, NetworkX, Tabulate

Natural Language Parsing for query understanding

TextRank Summarizer for concise incident summaries

Future Enhancements

Integrate with real SIEM logs (Splunk/ELK)

Add User Behavior Analytics (UBA)

Implement Machine Learning models for anomaly scoring

Extend SOC automation with threat enrichment APIs

 Author
Rumit Amonkar
