import os, re, sys, json, hmac, hashlib, urllib.parse

try:
    import pytest
    _HAVE_PYTEST = True
except ImportError:
    _HAVE_PYTEST = False
    class _Skipped(Exception):
        pass
    class _Mark:
        @staticmethod
        def skipif(cond, reason=""):
            def deco(fn):
                if cond:
                    fn.__skip__ = reason or "skip"
                return fn
            return deco
    class _PT:
        mark = _Mark()
        Skipped = _Skipped
        @staticmethod
        def skip(reason=""):
            raise _Skipped(reason)
    pytest = _PT()

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("HMAC_SECRET", "rgr13-test-hmac-secret")
os.environ.setdefault("PASSWORD_PEPPER", "rgr13-test-pepper")
import rgr13_fixtures as fx

SRC = fx.target_source()
PK = fx.private_key(SRC) if SRC else None
HS = os.environ["HMAC_SECRET"].encode()

def _alive():
    try:
        return fx.get("/").status_code < 500
    except Exception:
        return False
LIVE = _alive()
need_live = pytest.mark.skipif(not LIVE, reason="стенд :3000 недоступний")
need_src = pytest.mark.skipif(not SRC, reason="не вдалося прочитати код цілі (docker)")

@need_live
def test_f1_md5_hashes_leak_before():
    pl = "qwert')) UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM Users--"
    r = fx.get("/rest/products/search?q=" + urllib.parse.quote(pl))
    rows = r.json().get("data", []) if r.status_code == 200 else []
    hashes = [v for d in rows for v in d.values()
              if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{32}", v)]
    assert len(hashes) > 0, "SQLi не повернула MD5-хеші"

@need_live
def test_f2_key_directory_listed_before():
    r = fx.get("/encryptionkeys")
    assert r.status_code == 200
    assert "listing directory" in r.text.lower() or "jwt.pub" in r.text

@need_src
def test_f3_hardcoded_hmac_secret_before():
    assert fx.LEGACY_HMAC_SECRET in SRC, "захардкоджений секрет не знайдено в коді цілі"

@need_live
def test_f4_forged_admin_jwt_accepted_before():
    if not PK:
        pytest.skip("приватний ключ цілі недоступний")
    token = fx.forge_admin_jwt(PK)
    who = fx.get("/rest/user/whoami", headers={"Authorization": "Bearer " + token},
                 cookies={"token": token})
    email = (who.json().get("user") or {}).get("email")
    assert email == "admin@juice-sh.op", "підроблений admin-токен не прийнято"

@need_live
def test_f5_unsigned_coupon_accepted_before():
    coupon = fx.z85encode(b"DEC26-80")
    token, bid = fx.login_sqli()
    if not (token and bid):
        pytest.skip("не вдалося увійти через SQLi")
    cu = fx.requests.put(f"{fx.VULN}/rest/basket/{bid}/coupon/{urllib.parse.quote(coupon, safe='')}",
                         headers={"Authorization": "Bearer " + token}, timeout=10)
    assert cu.status_code == 200 and cu.json().get("discount"), "підроблений купон не прийнято"

@need_src
def test_f6_deluxe_reuses_signing_key_before():
    assert re.search(r"createHmac\(\s*['\"]sha256['\"]\s*,\s*privateKey", SRC), \
        "deluxeToken не використовує privateKey (реюз не підтверджено)"

@need_src
def test_f7_verify_without_algorithm_before():
    m = re.search(r"[\w.]*verify\s*\([^)]*publicKey[^)]*\)", SRC)
    assert m and "algorithm" not in m.group(0).lower(), \
        "перевірка JWT уже обмежує алгоритм (ваду не підтверджено)"

def test_f1_password_hash_fixed():
    h1 = fx.node("hash", "P@ssw0rd!")
    h2 = fx.node("hash", "P@ssw0rd!")
    assert not re.fullmatch(r"[0-9a-f]{32}", h1), "хеш схожий на MD5"
    assert h1 != h2, "хеш не солений"
    assert fx.node("compare", "P@ssw0rd!", h1) == "true"
    assert fx.node("compare", "wrong", h1) == "false"

def test_f2_keyserver_serves_only_pub_fixed():
    assert fx.node("servekey", "premium.key") == "deny"
    assert fx.node("servekey", "../lib/insecurity.ts") == "deny"
    assert fx.node("servekey", "jwt.pub") == "allow"

def test_f3_hmac_secret_not_hardcoded_fixed():
    legacy = hmac.new(fx.LEGACY_HMAC_SECRET.encode(), b"test", hashlib.sha256).hexdigest()
    assert fx.node("hmac", "test") != legacy, "hmac досі використовує старий захардкоджений секрет"

def test_f4_valid_rs256_token_accepted_fixed():
    res = json.loads(fx.node("verify_suite"))
    assert res["good"] is True, "коректний RS256-токен має прийматись"

def test_f5_forged_coupon_rejected_fixed():
    forged = fx.z85encode(b"DEC26-80")
    assert fx.node("coupon", forged) == "none", "підроблений z85-купон досі приймається"
    good = fx.node("gencoupon", "20")
    assert fx.node("coupon", good) == "20", "власний підписаний купон має прийматись"

def test_f6_deluxe_uses_separate_secret_fixed():
    email = "jim@juice-sh.op"
    expected = hmac.new(HS, (email + "deluxe").encode(), hashlib.sha256).hexdigest()
    assert fx.node("deluxe", email) == expected, "deluxeToken не використовує окремий HMAC_SECRET"

def test_f7_alg_confusion_rejected_fixed():
    res = json.loads(fx.node("verify_suite"))
    assert res["none"] is False, "токен alg:none приймається"
    assert res["hs"] is False, "токен HS256 (плутанина алгоритму) приймається"

if __name__ == "__main__" and not _HAVE_PYTEST:
    mod = sys.modules[__name__]
    items = [(n, f) for n, f in sorted(vars(mod).items())
             if n.startswith("test_") and callable(f)]
    npass = nskip = nfail = 0
    for n, f in items:
        skip = getattr(f, "__skip__", None)
        if skip:
            print(f"SKIP  {n}  ({skip})"); nskip += 1; continue
        try:
            f(); print(f"PASS  {n}"); npass += 1
        except pytest.Skipped as e:
            print(f"SKIP  {n}  ({e})"); nskip += 1
        except AssertionError as e:
            print(f"FAIL  {n}  {e}"); nfail += 1
        except Exception as e:
            print(f"ERROR {n}  {type(e).__name__}: {e}"); nfail += 1
    print(f"\nПідсумок: {npass} passed, {nskip} skipped, {nfail} failed")
    sys.exit(1 if nfail else 0)
