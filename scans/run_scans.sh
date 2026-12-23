#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-./juice-shop}"
ROOT="$(pwd)"
W="${WORKDIR:-/tmp/rgr13_work}"
SEMGREP="semgrep/semgrep:latest"; GITLEAKS="zricethezav/gitleaks:latest"

echo ">> [1/6] копіювання коду цілі у $W (before + after)..."
rm -rf "$W"; mkdir -p "$W/before" "$W/after" "$W/rules"
tar -C "$TARGET" --exclude=.git --exclude=node_modules --exclude=frontend/node_modules -cf - . | tar -C "$W/before" -xf -
tar -C "$TARGET" --exclude=.git --exclude=node_modules --exclude=frontend/node_modules -cf - . | tar -C "$W/after" -xf -
cp -r scans/rules/. "$W/rules/"
echo ">> накладаються виправлення на копію after (overlay + патч викликачів/залежностей)..."
cp -r fixes/overlay/lib/. "$W/after/lib/" 2>/dev/null || true
cp -r fixes/overlay/routes/. "$W/after/routes/" 2>/dev/null || true
cp -r fixes/overlay/models/. "$W/after/models/" 2>/dev/null || true
cp fixes/overlay/encryptionkeys/jwt.pub "$W/after/encryptionkeys/jwt.pub" 2>/dev/null || true
cp fixes/overlay/package.json "$W/after/package.json" 2>/dev/null || true
( cd "$W/after" && git init -q 2>/dev/null; git apply --unsafe-paths -p1 "$ROOT/fixes/patch/rgr13.patch" 2>/dev/null \
    || patch -p1 < "$ROOT/fixes/patch/rgr13.patch" >/dev/null 2>&1 || true )

mkdir -p scans/before scans/after
echo ">> [2/6] Semgrep before (оригінал)..."
docker run --rm -v "$W":/work "$SEMGREP" \
  semgrep --config p/javascript --config p/typescript --config /work/rules \
          --metrics=off --json -o "/work/before/semgrep.json" "/work/before" || true
cp "$W/before/semgrep.json" "scans/before/semgrep.json" 2>/dev/null || true

echo ">> [3/6] Semgrep after (виправлений)..."
docker run --rm -v "$W":/work "$SEMGREP" \
  semgrep --config p/javascript --config p/typescript --config /work/rules \
          --metrics=off --json -o "/work/after/semgrep.json" "/work/after" || true
cp "$W/after/semgrep.json" "scans/after/semgrep.json" 2>/dev/null || true

echo ">> [4/6] Gitleaks before..."
docker run --rm -v "$W/before":/repo "$GITLEAKS" \
  detect --source=/repo --no-git --report-format=json --report-path="/repo/gitleaks.json" --exit-code 0 || true
cp "$W/before/gitleaks.json" "scans/before/gitleaks.json" 2>/dev/null || true

echo ">> [5/6] Gitleaks after..."
docker run --rm -v "$W/after":/repo "$GITLEAKS" \
  detect --source=/repo --no-git --report-format=json --report-path="/repo/gitleaks.json" --exit-code 0 || true
cp "$W/after/gitleaks.json" "scans/after/gitleaks.json" 2>/dev/null || true

echo ">> [6/6] SCA: npm audit ДО (оригінальні залежності) і ПІСЛЯ (виправлені залежності)..."
mkdir -p scans/sca
( cd "$W/before" && rm -f package-lock.json
  npm install --package-lock-only --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 || true
  npm audit --json --omit=dev > "$ROOT/scans/sca/npm-audit-before.json" 2>/dev/null || true )
( cd "$W/after" && rm -f package-lock.json
  npm install --package-lock-only --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 || true
  npm audit --json --omit=dev > "$ROOT/scans/sca/npm-audit-after.json" 2>/dev/null || true )
cp "$ROOT/scans/sca/npm-audit-before.json" "$ROOT/scans/sca/npm-audit.json" 2>/dev/null || true
node -e 'const fs=require("fs");let j="?",e="?";try{const l=JSON.parse(fs.readFileSync(process.argv[1])).packages||{};j=(l["node_modules/jsonwebtoken"]||{}).version||"?";e=("node_modules/express-jwt" in l)?"present":"removed";}catch(x){}console.log(">> after-lock: jsonwebtoken="+j+"  express-jwt="+e)' "$W/after/package-lock.json" 2>/dev/null || true
( cd "$W/before" && npx --yes @cyclonedx/cyclonedx-npm --package-lock-only --output-file "$ROOT/scans/sca/sbom.cdx.json" >/dev/null 2>&1 || true )
echo ">> Результати: scans/before, scans/after, scans/sca (npm-audit-before/after)."
