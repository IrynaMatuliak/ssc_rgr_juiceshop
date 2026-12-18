#!/usr/bin/env python3
import json
def load(p):
    try:
        with open(p, encoding="utf-8") as f: return json.load(f)
    except Exception: return None
def semgrep_all(d):
    return len((d or {}).get("results", []))
def semgrep_custom(d):
    return sum(1 for r in (d or {}).get("results", []) if "rgr13" in r.get("check_id", ""))
def gitleaks_privatekey(d):
    return sum(1 for x in (d or []) if x.get("RuleID") == "private-key")
sg = load("scans/before/semgrep.json")
gl = load("scans/before/gitleaks.json")
print(f"before | Semgrep усього: {semgrep_all(sg):3} | власні правила: {semgrep_custom(sg):2} | Gitleaks приватних ключів: {gitleaks_privatekey(gl):2}")
