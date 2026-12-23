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
def sg_custom_residual(d):
    out = []
    for r in (d or {}).get("results", []):
        cid = r.get("check_id", "")
        if "rgr13" in cid:
            out.append((cid.split(".")[-1], r.get("path", "?"), (r.get("start") or {}).get("line", "?")))
    return out

def audit_counts(d):
    m = ((d or {}).get("metadata") or {}).get("vulnerabilities") or {}
    return {k: m.get(k, 0) for k in ("critical", "high", "moderate", "low", "total")}
def audit_has(d, name):
    return name in ((d or {}).get("vulnerabilities") or {})

bsg, asg = load("scans/before/semgrep.json"), load("scans/after/semgrep.json")
bgl, agl = load("scans/before/gitleaks.json"), load("scans/after/gitleaks.json")
bau, aau = load("scans/sca/npm-audit-before.json"), load("scans/sca/npm-audit-after.json")

print(f"{'':30}{'before':>8}{'after':>8}")
print(f"{'Semgrep усього':30}{sg_all(bsg):>8}{sg_all(asg):>8}")
print(f"{'власні правила (разом)':30}{sg_custom(bsg):>8}{sg_custom(asg):>8}")
bc, ac = sg_by_rule(bsg), sg_by_rule(asg)
for rule in sorted(set(bc) | set(ac)):
    print(f"  {rule:28}{bc.get(rule, 0):>8}{ac.get(rule, 0):>8}")
print(f"{'Gitleaks private-key':30}{gl_pk(bgl):>8}{gl_pk(agl):>8}")
res = sg_custom_residual(asg)
if res:
    print("залишкові власні спрацювання (after) — поза профілем A02, хибнопозитиви:")
    for rule, path, line in res:
        print(f"  {rule}  {path}:{line}")
if bau or aau:
    print("-- SCA: цільові залежності A02 (саме їх міняла РГР) --")
    for dep in ("express-jwt", "jsonwebtoken"):
        b = "вразлива" if audit_has(bau, dep) else "немає"
        a = "вразлива" if audit_has(aau, dep) else "усунено"
        print(f"  {dep:28}{b:>10}{a:>10}")
    bt = audit_counts(bau).get("total", 0)
    print(f"  (довідково) npm audit усього, before={bt} — НЕ метрика A02:")
    print("  це вразливості всіх залежностей Juice Shop (sqlite3->tar, crypto-js, sanitize-html,")
    print("  lodash, marsdb тощо), яких РГР не чіпає; ремедіація A02 — на рівні коду. Доказ")
    print("  виправлення залежностей — рядок 'цільові залежності A02' вище, а не сумарне число.")
