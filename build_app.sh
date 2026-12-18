#!/bin/zsh
# Builds "Network Monitor.app" and puts it in Applications.
# Run it again after changing the code. To put it somewhere else, add a folder:
#   ./build_app.sh ~/Desktop
set -e
FOLDER="${1:-/Applications}"
FOLDER="${FOLDER:A}"
cd "${0:A:h}"

ID="local.network-monitor"
TARGET="$FOLDER/Network Monitor.app"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/Network Monitor.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$WORK/icon.iconset"

# Never replace a different app that happens to have the same name.
if [[ -e "$TARGET" ]]; then
    FOUND=$(defaults read "$TARGET/Contents/Info" CFBundleIdentifier 2>/dev/null || true)
    if [[ "$FOUND" != "$ID" ]]; then
        echo "Stopped: $TARGET is a different app."
        exit 1
    fi
fi

PYTHON=$(python3 -c 'import sys; print(sys.executable)')
[[ -x "$PYTHON" ]] || { echo "Stopped: Python 3 not found."; exit 1; }

echo "Building..."
swiftc -O -parse-as-library -target "$(uname -m)-apple-macos13.0" \
    mac_app/{App,Monitor,Notifier,MainView,Sidebar,LogTable,Details}.swift \
    -o "$APP/Contents/MacOS/Network Monitor"
cp network_monitor.py "$APP/Contents/Resources/"

swiftc mac_app/icon.swift -o "$WORK/icon"
"$WORK/icon" "$WORK/icon.png"
for size in 16 32 128 256 512; do
    sips -z $size $size "$WORK/icon.png" \
        --out "$WORK/icon.iconset/icon_${size}x${size}.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$WORK/icon.png" \
        --out "$WORK/icon.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$WORK/icon.iconset" -o "$APP/Contents/Resources/icon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>Network Monitor</string>
    <key>CFBundleIdentifier</key><string>$ID</string>
    <key>CFBundleExecutable</key><string>Network Monitor</string>
    <key>CFBundleIconFile</key><string>icon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>2.0</string>
    <key>CFBundleVersion</key><string>2</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>PythonPath</key><string>$PYTHON</string>
</dict></plist>
PLIST

codesign --force --sign - "$APP"
rm -rf "$TARGET"
ditto "$APP" "$TARGET"
echo "Installed: $TARGET"
