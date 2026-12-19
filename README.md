# ssc_rgr_juiceshop — аудит захищеності (варіант 13)

РГР з дисципліни «Безпека програмного забезпечення».

- Виконала: Матуляк І. І., група ІП-31
- Ціль: **OWASP Juice Shop** · Профіль: **криптографічні недоліки (A02:2021)**

## Структура

| Тека          | Зміст                                                                                                                                                                         |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `deploy/`       | стенди: вразливий :3000 (оригінальний образ) і демонстраційний виправлений :3001 (секрети з env + keyServer)    |
| `threat_model/` | модель загроз: `cvss.py`, `dfd.png`, `threats.json`                                                                                                              |
| `scans/`        | `rules/` (власні правила Semgrep), `before/`, `after/`, `sca/`, `run_scans.sh`, `summarize.py`                                                            |
| `fixes/`        | `original/` → `overlay/` → `diff/` (виправлення 7 вразливостей) + `verify/` (ізольований криптомодуль для тестів) |
| `tests/`        | регресія: `test_crypto_remediation.py` (pytest, 14 тестів), `consistency_check.py`, `cryptoFixes.unit.test.ts`                                                 |
| `audit/`        | докази експлуатації (`evidence/`, `summary.json`) і знімки екрана (`screens/`)                                                                |

## Відтворення

```bash
# 1) ціль
git clone https://github.com/juice-shop/juice-shop ./juice-shop
# 2) стенд: вразливий :3000 (+ демонстраційний виправлений :3001)
docker compose -f deploy/compose.yml up -d --build
# 3) сканування «до/після» (Semgrep + Gitleaks + SCA)
bash scans/run_scans.sh && python3 scans/summarize.py
# 4) докази експлуатації (Етап 3) на :3000
pip install -r tests/test_requirements.txt
python3 audit/collect_evidence.py
# 5) регресійні тести виправлень (Етап 4)
( cd fixes/verify && npm install )
python3 -m pytest tests/test_crypto_remediation.py -v
python3 tests/consistency_check.py
```

## Підтверджені вразливості (профіль A02)

- **F1** слабке хешування паролів MD5 — CWE-327/916
- **F2** витік службових ключів через `/encryptionkeys` — CWE-200/321
- **F3** захардкоджений HMAC-секрет — CWE-798
- **F4** підробка JWT приватним ключем із коду — CWE-347
- **F5** підробка купона (z85 без підпису) — CWE-330
- **F6** повторне використання ключа підпису як секрету HMAC (`deluxeToken`) — CWE-323
- **F7** перевірка JWT без контролю алгоритму — CWE-347

## Статус виправлень

Виправлення подано як патчі коду (`fixes/overlay`, `fixes/diff`). Дієвість доведено
регресійними тестами (14/14) і повторним скануванням (власні правила 7 → профіль 0).
Стенд :3001 — демонстраційний (образ Juice Shop скомпільовано, тож overlay не змінює
рантайм); повнота F1–F7 підтверджується тестами, а не образом.

## Безпека і право

Аудит лише над власним ізольованим стендом на 127.0.0.1.
Клон `juice-shop` і робочі `node_modules` не комітяться (`.gitignore`).
