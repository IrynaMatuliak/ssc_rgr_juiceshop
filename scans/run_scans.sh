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
echo ">> накладаються виправлення (fixes/overlay) на копію after..."
cp -r fixes/overlay/. "$W/after/"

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

echo ">> [6/6] SCA (npm audit + SBOM) — залежності не змінювались, лише before..."
mkdir -p scans/sca
( cd "$TARGET" && npm audit --json > "$ROOT/scans/sca/npm-audit.json" || true )
( cd "$TARGET" && npx --yes @cyclonedx/cyclonedx-npm --package-lock-only --output-file "$ROOT/scans/sca/sbom.cdx.json" || true )
echo ">> Результати: scans/before, scans/after, scans/sca."
