# NEXUS store submission notes

Public support contact — rajasethupathyka@gmail.com

## Chrome Web Store

**NEXUS · Browser intelligence**

Check the origin of the page you are viewing. Review signs such as unencrypted HTTP and numeric addresses, or extract a short passage of visible text locally. A check cannot guarantee that a page is trustworthy.

For history and alerts, install the separate local NEXUS desktop workspace and pair using a temporary code. Monitoring is off until you enable it and allow site access. You can turn it off or unlink at any time.

### Reviewer instructions

Use the extension ZIP from the Linux verification job. Its root contains manifest.json. Open a normal HTTPS page, click the toolbar icon and select Check locally. No account is needed. For optional monitoring install the matching desktop build following README.md, create a local account and generate a code in Settings. Pair, allow monitoring, visit example.org, inspect Overview and turn monitoring off. Use store-overview.png from the screenshots artifact as a companion dashboard screenshot. Supply a publicly accessible desktop installation link before submission.

Single purpose is to inspect web destinations and explain browsing risk. Declare web history, website content, user activity and authentication information, and review the current console questions against privacy.md. No remote executable code.

- activeTab and scripting read the selected destination and extract visible sentences on request.
- storage keeps pairing state, preferences and pending events in the browser profile.
- alarms retries delivery and pending device updates.
- webRequest observes main-frame navigation and redirect events.
- Loopback access connects to the local workspace. Optional HTTP and HTTPS access allows monitoring across sites after consent.

## Google Play

**NEXUS Link Check**

Check pasted or shared links offline before you open them.

Share a single HTTP or HTTPS URL to NEXUS or paste it into the app. Review the destination and check for unencrypted links, disguised hosts, numeric addresses, encoded domain names, unusual ports and long subdomain chains. No account, ads, browsing permission or internet connection required. Clear the result with one tap.

This app checks link structure only. It cannot establish that a site is safe, check live reputation or monitor other apps.

### Release procedure

The Android workflow produces a debug APK for device testing and an unsigned release AAB. Test sharing, pasting, malformed input, rotation, large text and clearing on Android before release. Confirm the permanent package name io.github.raja2110.nexus before first upload. Sign the AAB with the publisher's upload key using jarsigner and verify the signed bundle. Never commit the key or passwords. Use Play App Signing and the testing track required by the publisher account. Provide actual device screenshots, store artwork, contact information, a public privacy URL and accurate content rating and Data safety declarations. This build has no network permission or third-party SDKs. It collects and shares no data off device.

## Listing materials

- [Privacy policy](https://github.com/raja-2110/NEXUS/blob/blueprint-v1/docs/privacy.md)
- [Chrome promotional tile](store/chrome-tile.png)
- [Play icon](store/play-icon.png)
- [Play feature graphic](store/play-feature.png)

Android screenshots use the debug build with controlled example data. The release build blocks screen capture to protect shared links.
