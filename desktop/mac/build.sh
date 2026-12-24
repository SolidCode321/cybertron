#!/usr/bin/env bash
# Builds desktop/dist/CyberTron.dmg (Apple silicon + Intel, macOS 12+). Needs Xcode's command line tools.
#   CONSOLE_URL=https://console.example.com desktop/mac/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

CONSOLE_URL="${CONSOLE_URL:-https://cybertron-home.duckdns.org}"
CONSOLE_URL="${CONSOLE_URL%/}"
[[ $CONSOLE_URL =~ ^https?://[A-Za-z0-9.:-]+$ ]] || { echo "bad CONSOLE_URL: $CONSOLE_URL" >&2; exit 1; }
VERSION="$(cat VERSION)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/dmg/CyberTron.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$WORK/icon.iconset" dist

read -ra archs <<<"${ARCHS:-arm64 x86_64}" # ARCHS=arm64: newest command line tools cannot link Intel
for arch in "${archs[@]}"; do
  swiftc -O -target "$arch-apple-macos12" -o "$WORK/bin-$arch" mac/main.swift
done
lipo -create "$WORK"/bin-* -output "$APP/Contents/MacOS/CyberTron"

for s in 16 32 128 256 512; do
  sips -z $s $s icon.png --out "$WORK/icon.iconset/icon_${s}x$s.png" >/dev/null
  sips -z $((s * 2)) $((s * 2)) icon.png --out "$WORK/icon.iconset/icon_${s}x$s@2x.png" >/dev/null
done
iconutil -c icns "$WORK/icon.iconset" -o "$APP/Contents/Resources/icon.icns"
cp ../agent/install.sh "$APP/Contents/Resources/install.sh"

cat >"$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.cybertron.desktop</string>
  <key>CFBundleName</key><string>CyberTron</string>
  <key>CFBundleExecutable</key><string>CyberTron</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
  <key>CFBundleURLTypes</key><array><dict>
    <key>CFBundleURLName</key><string>com.cybertron.desktop</string>
    <key>CFBundleURLSchemes</key><array><string>cybertron</string></array>
  </dict></array>
  <key>CTConsole</key><string>$CONSOLE_URL</string>
</dict>
</plist>
PLIST

# shortcut: ad-hoc signature, so macOS asks people to choose "Open Anyway" once. Sign with a
# Developer ID and notarize here when the project has a paid Apple developer account.
codesign --force --sign - "$APP"
"$APP/Contents/MacOS/CyberTron" --self-test

ln -s /Applications "$WORK/dmg/Applications"
rm -f dist/CyberTron.dmg
hdiutil create -quiet -volname CyberTron -srcfolder "$WORK/dmg" -format UDZO dist/CyberTron.dmg
echo "desktop/dist/CyberTron.dmg ($CONSOLE_URL, $VERSION)"
