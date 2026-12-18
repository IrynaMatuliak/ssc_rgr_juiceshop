# ssc_rgr_juiceshop — аудит захищеності (варіант 13)

РГР з дисципліни «Безпека програмного забезпечення».
- Виконала: Матуляк І. І., група ІП-31
- Ціль: **OWASP Juice Shop** · Профіль: **криптографічні недоліки**

## Структура
| Тека | Зміст |
|---|---|
| `deploy/` | стенд: вразлива (3000) і виправлена (3001) копії |
| `docs/threat_model/` | модель загроз: `cvss.py`, `dfd.png`, `threats.json` |
| `scans/` | `rules/` (власні правила Semgrep), `before/`, `after/`, `sca/`, `run_scans.sh` |
| `fixes/` | `original/` → `overlay/` → `diff/` (виправлення 5 вразливостей) |
| `tests/` | регресійні тести (node:test) |
| `audit/` | докази (`evidence/`) і знімки екрана (`screens/`) |

## Відтворення
```bash
# 1) ціль
git clone https://github.com/juice-shop/juice-shop ./juice-shop && ( cd juice-shop && npm install )
# 2) стенд (вразливий + виправлений)
docker compose -f deploy/compose.yml up -d --build
# 3) прогін сканерів «до/після»
bash scans/run_scans.sh
# 4) регресійні тести
cp tests/cryptoFixes.unit.test.ts juice-shop/test/server/ && ( cd juice-shop && npm run test:server )
```

## Підтверджені вразливості
F1 MD5 (CWE-327) · F2 витік RSA-ключа (CWE-321/798/200) · F3 HMAC-секрет (CWE-798)
· F4 підробка JWT (CWE-347) · F5 підробка купона (CWE-330).

## Безпека і право
Аудит лише над власним стендом на 127.0.0.1. Клон `juice-shop` не комітиться.
