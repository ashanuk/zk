#!/usr/bin/env bash
# Build the app and run it on an Android emulator or USB phone.
#
# - Uses a connected device if there is one; otherwise boots an emulator
#   ($ZK_AVD, or the first AVD found) and waits for it.
# - Forwards the device's localhost:8080 to zk-server on this machine
#   (adb reverse), which is the URL the app is built against.
set -euo pipefail

cd "$(dirname "$0")/.."

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
ADB="$SDK/platform-tools/adb"
EMULATOR="$SDK/emulator/emulator"
API_PORT="${ZK_API_PORT:-8080}"

[ -x "$ADB" ] || { echo "adb not found at $ADB — set ANDROID_HOME to your Android SDK." >&2; exit 1; }

if ! curl -sf -m 2 "http://127.0.0.1:$API_PORT/api/health" >/dev/null; then
  echo "⚠  zk-server is not answering on port $API_PORT. Start it with: cargo run -p zk-server" >&2
fi

if ! "$ADB" devices | grep -qE $'\t(device)$'; then
  [ -x "$EMULATOR" ] || { echo "No device connected and no emulator at $EMULATOR." >&2; exit 1; }
  AVD="${ZK_AVD:-$("$EMULATOR" -list-avds | head -n 1)}"
  [ -n "$AVD" ] || { echo "No AVDs found. Create one (see README → Android emulator)." >&2; exit 1; }
  echo "▶ Starting emulator '$AVD'…"
  nohup "$EMULATOR" -avd "$AVD" -no-snapshot-save >/dev/null 2>&1 &
  "$ADB" wait-for-device
  until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
  echo "✔ Emulator booted."
fi

echo "▶ Building app…"
VITE_API_URL="http://localhost:$API_PORT" npm run cap:sync
(cd android && ./gradlew assembleDebug -q)

"$ADB" reverse "tcp:$API_PORT" "tcp:$API_PORT" >/dev/null
"$ADB" install -r android/app/build/outputs/apk/debug/app-debug.apk
"$ADB" shell am force-stop lk.aca.zkidentity.demo
"$ADB" shell monkey -p lk.aca.zkidentity.demo -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
echo "✔ App launched."
