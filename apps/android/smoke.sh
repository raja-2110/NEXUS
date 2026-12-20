set -eu
cd "$(dirname "$0")"
mkdir -p screenshots
adb install build/outputs/apk/debug/*.apk
component=io.github.raja2110.nexus/.MainActivity
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard

wait_for_text() {
    for attempt in {1..12}; do
        file="/sdcard/nexus-$2-$attempt.xml"
        if adb shell uiautomator dump "$file" >/dev/null &&
            adb shell cat "$file" | grep -Fq "$1"; then
            return 0
        fi
        # Only recover a system launcher hang on this disposable CI emulator.
        # Never dismiss a crash or ANR belonging to the application under test.
        if adb shell dumpsys window | grep -F 'mCurrentFocus=' | grep -Fq 'Application Not Responding: com.android.launcher3'; then
            echo "Closing unresponsive emulator launcher"
            adb shell am force-stop com.android.launcher3
        fi
        sleep 1
    done
    echo "Missing $2 screen on emulator" >&2
    adb shell dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' || true
    adb logcat -d -s AndroidRuntime:E | tail -30
    return 1
}

adb shell am start -W -n "$component"
wait_for_text "Check a link" home
adb exec-out screencap -p > screenshots/home.png
adb shell am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT http://example.org -n "$component"
wait_for_text "HTTP leaves traffic unencrypted" check
adb exec-out screencap -p > screenshots/check.png
adb shell am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT https://example.org/paypal.com/private -n "$component"
wait_for_text "A familiar domain appears in the path" advisory
