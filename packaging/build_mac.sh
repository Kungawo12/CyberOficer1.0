#!/usr/bin/env bash
# Build CyberOfficer.app and a double-click .dmg for macOS.
# Run from the PROJECT ROOT:  bash packaging/build_mac.sh
set -euo pipefail

echo "▶ 1/4  Ensuring build tools…"
python3 -m pip install --quiet --upgrade pyinstaller
# create-dmg makes the pretty drag-to-Applications window (brew install create-dmg).
command -v create-dmg >/dev/null || echo "  (optional) 'brew install create-dmg' for a nicer .dmg"

echo "▶ 2/4  Cleaning old builds…"
rm -rf build dist

echo "▶ 3/4  Building the .app (onedir, ad-hoc signed automatically)…"
pyinstaller cyberofficer.spec --noconfirm          # canonical spec lives at repo root

echo "▶ 4/4  Packing the .dmg…"
if command -v create-dmg >/dev/null; then
  create-dmg \
    --volname "CyberOfficer" \
    --app-drop-link 450 180 \
    --window-size 720 400 \
    "dist/CyberOfficer.dmg" "dist/CyberOfficer.app"
else
  # Fallback: plain disk image with no Python/brew needed.
  hdiutil create -volname "CyberOfficer" -srcfolder "dist/CyberOfficer.app" \
    -ov -format UDZO "dist/CyberOfficer.dmg"
fi

echo "✅ Done →  dist/CyberOfficer.dmg"
echo "   Internal users: first launch = right-click the app → Open → Open"
echo "   (Gatekeeper asks once because we ad-hoc sign; no Apple account needed.)"
