import os, sys, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("HMAC_SECRET", "rgr13-test-hmac-secret")
os.environ.setdefault("PASSWORD_PEPPER", "rgr13-test-pepper")
import rgr13_fixtures as fx

def flip(s, i):
    c = "0" if s[i] != "0" else "1"
    return s[:i] + c + s[i+1:]

checks = []

def check(name, ok):
    checks.append((name, ok))
    print(f"[{'OK' if ok else 'FAIL'}] {name}")

coupon = fx.node("gencoupon", "20")
raw = base64.b64decode(coupon).decode()
payload, sig = raw.split("|")
tampered = base64.b64encode((payload + "|" + flip(sig, 0)).encode()).decode()
check("купон зі зміненим підписом відхиляється", fx.node("coupon", tampered) == "none")

h = fx.node("hash", "P@ssw0rd!")
tampered_h = flip(h, len(h) - 1)
check("підроблений хеш пароля не проходить перевірку", fx.node("compare", "P@ssw0rd!", tampered_h) == "false")

check("коректний власний купон приймається", fx.node("coupon", coupon) == "20")

check("deluxeToken детермінований", fx.node("deluxe", "a@b.c") == fx.node("deluxe", "a@b.c"))

passed = sum(1 for _, ok in checks if ok)
print(f"\nmutation-перевірка: {passed}/{len(checks)} пройдено")
sys.exit(0 if passed == len(checks) else 1)
