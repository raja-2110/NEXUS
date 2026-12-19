set -eu
cd "$(dirname "$0")"
mkdir -p screenshots
adb install build/outputs/apk/debug/*.apk
component=io.github.raja2110.nexus/.MainActivity
adb shell am start -W -n "$component"
sleep 2
adb shell uiautomator dump /sdcard/window.xml
adb shell cat /sdcard/window.xml | grep -q "Check a link"
adb exec-out screencap -p > screenshots/home.png
adb shell am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT http://example.org -n "$component"
sleep 2
adb shell uiautomator dump /sdcard/window.xml
adb shell cat /sdcard/window.xml | grep -q "HTTP leaves traffic unencrypted"
adb exec-out screencap -p > screenshots/check.png
