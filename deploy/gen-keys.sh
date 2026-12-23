#!/usr/bin/env bash
# Генерує СВІЖУ пару ключів JWT (2048-біт RSA) і секрети для виправленого стенду :3001.
# Приватний ключ -> deploy/secrets/jwt.key (у .gitignore, монтується в рантаймі).
# Публічний ключ -> fixes/overlay/encryptionkeys/jwt.pub (пакується в образ, віддається як .pub).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
mkdir -p "$HERE/secrets"

node -e '
const c = require("crypto"), fs = require("fs");
const { publicKey, privateKey } = c.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});
fs.writeFileSync(process.argv[1], privateKey);
fs.writeFileSync(process.argv[2], publicKey);
' "$HERE/secrets/jwt.key" "$ROOT/fixes/overlay/encryptionkeys/jwt.pub"
chmod 600 "$HERE/secrets/jwt.key"

HMAC=$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')
PEPPER=$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')
cat > "$HERE/.env" <<EOF
HMAC_SECRET=$HMAC
PASSWORD_PEPPER=$PEPPER
EOF
chmod 600 "$HERE/.env"

echo "Згенеровано:"
echo "  $HERE/secrets/jwt.key            (приватний, не комітиться)"
echo "  $ROOT/fixes/overlay/encryptionkeys/jwt.pub (публічний, ротований)"
echo "  $HERE/.env                       (HMAC_SECRET, PASSWORD_PEPPER)"