#!/usr/bin/env python3
import json, collections
def load(p):
    try:
        with open(p, encoding="utf-8") as f: return json.load(f)
    except Exception: return None
def sg_all(d): return len((d or {}).get("results", []))
def sg_custom(d): return sum(1 for r in (d or {}).get("results", []) if "rgr13" in r.get("check_id", ""))
def sg_by_rule(d):
    c = collections.Counter()
    for r in (d or {}).get("results", []):
        cid = r.get("check_id", "")
        if "rgr13" in cid:
            c[cid.split(".")[-1]] += 1
    return c
def gl_pk(d): return sum(1 for x in (d or []) if x.get("RuleID") == "private-key")

bsg, asg = load("scans/before/semgrep.json"), load("scans/after/semgrep.json")
bgl, agl = load("scans/before/gitleaks.json"), load("scans/after/gitleaks.json")

print(f"{'':30}{'before':>8}{'after':>8}")
print(f"{'Semgrep усього':30}{sg_all(bsg):>8}{sg_all(asg):>8}")
print(f"{'власні правила (разом)':30}{sg_custom(bsg):>8}{sg_custom(asg):>8}")
bc, ac = sg_by_rule(bsg), sg_by_rule(asg)
for rule in sorted(set(bc) | set(ac)):
    print(f"  {rule:28}{bc.get(rule, 0):>8}{ac.get(rule, 0):>8}")
print(f"{'Gitleaks private-key':30}{gl_pk(bgl):>8}{gl_pk(agl):>8}")
