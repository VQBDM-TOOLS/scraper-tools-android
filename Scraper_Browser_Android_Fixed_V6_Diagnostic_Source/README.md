# Scraper Browser Android — Alpha 1

Android browser shell using WebView, with the Scraper Tools V5.2.0 workspace packaged as local assets.

## Current scope

- Android WebView browser with address bar, back/forward, refresh, home, and multiple tabs.
- Scraper Tools workspace opened from the browser toolbar.
- A small compatibility layer maps the extension's runtime messaging, tabs, and local storage calls to the Android app.
- The content script is injected only into `https://cco-work-agent.bantusaku.id/`.
- Auth headers are kept in memory for the current app session; the shim only observes the known CCO API origin.
- Exported files are saved under `Download/ScraperBrowser` on Android 10+.
- Existing license validation and owner-controlled feature locks are retained from the supplied extension files.

## Build

Requirements: JDK 17, Gradle 8.9, Android SDK Platform 35, Android Build Tools 35.0.0.

```bash
gradle :app:assembleDebug
```

APK output:

`app/build/outputs/apk/debug/app-debug.apk`

A GitHub Actions workflow is included at `.github/workflows/build-android.yml`. After this project is placed in a GitHub repository, the workflow can build and upload the APK artifact automatically.

## Important validation notes

This is an initial Android port, not a verified production release. It has not yet been built in this environment because Android SDK/Gradle are not installed here. It has not been tested against a live CCO account or the live license server. In particular, WebView request-header capture, cookie/session behavior, license-server CORS, file export, and the complete scraper workflow must be validated on an Android device before relying on it.

The app does not bypass login, license checks, owner feature locks, server throttling, or access-denial responses. It uses the user's normal logged-in session and retains conservative request behavior from the supplied scraper.


## Alpha 2 – native WebView routing fix

- The Tools WebView no longer relies on a cached Chrome-style tab ID to resolve the browser surface.
- Native routing resolves the requested browser tab first, then the active browser WebView, then the first existing WebView.
- `sendToSite` still validates that the resolved page is on an approved CCO host and that the scraper content runtime has been injected before dispatching scraper commands.
- The refresh bridge uses the same native WebView resolver, so refresh and scraper messaging target the same browser instance.
- JavaScript files pass `node --check`. An Android Gradle build has not been run in this environment.


## V6 diagnostic build

- Reports safe authentication diagnostics only: CCO host, cookie names, captured auth header names, injection state, and page load state. Cookie and header values are never displayed.
- This build is intended to identify the CCO session mechanism; it does not treat arbitrary cookies as proof of authentication.
