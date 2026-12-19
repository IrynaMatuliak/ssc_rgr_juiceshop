# Регресійні тести (Етап 4)

Перевіряють, що виправлення F1–F7 усувають вразливості.

| Файл | Призначення |
|---|---|
| `test_crypto_remediation.py` | 14 тестів pytest: 7 «ДО» (живі експлойти на :3000) + 7 «ПІСЛЯ» (виправлені функції) |
| `rgr13_fixtures.py` | допоміжні функції (виклик Node-модуля, SQLi-вхід, підробка JWT, z85) |
| `consistency_check.py` | mutation-перевірка: змінений підпис/хеш відхиляється |
| `cryptoFixes.unit.test.ts` | ті самі виправлення як unit-тести Node (`node --test`) — альтернативний прогін |
| `test_requirements.txt` | залежності Python |

«ПІСЛЯ»-тести виконують **той самий виправлений код** через ізольований модуль
`fixes/verify/fixed_crypto.mjs` (без усього застосунку, бо Juice Shop скомпільовано).

## Запуск
```bash
# 1) Node-залежності виправленого модуля (готові бінарники, зазвичай без компіляції)
cd fixes/verify && npm install && cd ../..

# 2) Python-залежності
pip install -r tests/test_requirements.txt

# 3) стенд :3000 піднятий (для «ДО»-тестів) — як на Етапі 3
python3 -m pytest tests/test_crypto_remediation.py -v

# 4) mutation-перевірка
python3 tests/consistency_check.py
```
Очікувано: 14 passed (або «ДО»-тести skip, якщо :3000 не піднято / docker недоступний),
mutation-перевірка 4/4.
