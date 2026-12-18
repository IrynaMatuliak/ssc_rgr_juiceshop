#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-./juice-shop}"
ROOT="$(pwd)"
W="${WORKDIR:-/tmp/rgr13_work}"
SEMGREP="semgrep/semgrep:latest"; GITLEAKS="zricethezav/gitleaks:latest"

echo ">> [1/4] копіюється код цілі у $W (без .git/node_modules)..."
rm -rf "$W"; mkdir -p "$W/before" "$W/rules"
tar -C "$TARGET" --exclude=.git --exclude=node_modules --exclude=frontend/node_modules -cf - . | tar -C "$W/before" -xf -
cp -r scans/rules/. "$W/rules/"

mkdir -p scans/before
echo ">> [2/4] SAST Semgrep..."
docker run --rm -v "$W":/work "$SEMGREP" \
  semgrep --config p/javascript --config p/typescript --config /work/rules \
          --metrics=off --json -o "/work/before/semgrep.json" "/work/before" || true
cp "$W/before/semgrep.json" "scans/before/semgrep.json" 2>/dev/null || true

echo ">> [3/4] Gitleaks..."
docker run --rm -v "$W/before":/repo "$GITLEAKS" \
  detect --source=/repo --no-git --report-format=json --report-path="/repo/gitleaks.json" --exit-code 0 || true
cp "$W/before/gitleaks.json" "scans/before/gitleaks.json" 2>/dev/null || true

echo ">> [4/4] SCA (npm audit + SBOM)..."
mkdir -p scans/sca
( cd "$TARGET" && npm audit --json > "$ROOT/scans/sca/npm-audit.json" || true )
( cd "$TARGET" && npx --yes @cyclonedx/cyclonedx-npm --package-lock-only --output-file "$ROOT/scans/sca/sbom.cdx.json" || true )
echo ">> Результати: scans/before, scans/sca."
