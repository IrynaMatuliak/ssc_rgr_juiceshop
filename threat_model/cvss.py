from __future__ import annotations

import json
import math
import os
import sys

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
METRICS = {
    "AV": set(AV), "AC": set(AC), "PR": {"N", "L", "H"}, "UI": set(UI),
    "S": {"U", "C"}, "C": set(CIA), "I": set(CIA), "A": set(CIA),
}


def _roundup(x):
    i = round(x * 100000)
    return (i / 100000.0) if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def parse(vector):
    return dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/"))


def validate(vector):
    m = parse(vector)
    if set(m) != set(METRICS):
        return False
    return all(m[k] in METRICS[k] for k in METRICS)


def base_score(vector):
    m = parse(vector)
    scope_changed = m["S"] == "C"
    pr = (PR_C if scope_changed else PR_U)[m["PR"]]
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
              if scope_changed else 6.42 * iss)
    exploit = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        return 0.0
    raw = min((1.08 if scope_changed else 1.0) * (impact + exploit), 10)
    return _roundup(raw)


def rank(score):
    if score >= 9.0:
        return "критичний"
    if score >= 7.0:
        return "високий"
    if score >= 4.0:
        return "середній"
    if score > 0.0:
        return "низький"
    return "немає"


def score_all():
    here = os.path.dirname(os.path.abspath(__file__))
    threats = json.load(open(os.path.join(here, "threats.json"), encoding="utf-8"))["threats"]
    lines = [
        "Розрахунок базових оцінок CVSS v3.1 — варіант 13 (OWASP Juice Shop)",
        "Джерело векторів: threat_model/threats.json",
        "Формула: CVSS v3.1 Base Score (FIRST.org)",
        "=" * 70,
        f"{'№':<6}{'Вектор CVSS':<48}{'Оцінка':<8}{'Рівень'}",
        "-" * 70,
    ]
    buckets = {"критичний": 0, "високий": 0, "середній": 0, "низький": 0}
    for t in threats:
        s = base_score(t["vec"])
        r = rank(s)
        buckets[r] = buckets.get(r, 0) + 1
        lines.append(f"{t['id']:<6}{t['vec']:<48}{s:<8}{r}")
    lines += [
        "-" * 70,
        f"Усього загроз: {len(threats)}",
        f"  критичних (>=9.0): {buckets['критичний']}",
        f"  високих  (7.0-8.9): {buckets['високий']}",
        f"  середніх (4.0-6.9): {buckets['середній']}",
        f"  низьких  (<4.0):    {buckets['низький']}",
        "=" * 70,
    ]
    out = "\n".join(lines) + "\n"
    with open(os.path.join(here, "cvss_scores.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--all":
        print(score_all())
    else:
        v = sys.argv[1] if len(sys.argv) > 1 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        print(f"{v}\nбазова оцінка: {base_score(v)}  ({rank(base_score(v))})")
