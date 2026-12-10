---
language: Mobile (Android / iOS / cross-platform)
aliases: [Swift, Dart, Kotlin (Android), Java (Android), Objective-C (iOS), .swift, .dart, .kt, .java, .m, AndroidManifest.xml, Info.plist, .entitlements, network_security_config.xml, build.gradle, build.gradle.kts, Podfile, Package.swift, pubspec.yaml, capacitor.config.ts, capacitor.config.json, config.xml, app.json, app.config.js]
frameworks: [Android SDK, Jetpack, Jetpack Compose, OkHttp, Retrofit, Room, UIKit, SwiftUI, URLSession, Alamofire, CryptoKit, React Native, Expo, Flutter, Capacitor, Ionic, Cordova]
---

# Mobile (Android / iOS / cross-platform) - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Select this profile when `AndroidManifest.xml`, `Info.plist`/`*.xcodeproj`, `pubspec.yaml` (Flutter), `react-native`/`expo` in `package.json`, or `capacitor.config.*`/Cordova `config.xml` exist; server-side Kotlin/Java/Swift use their own profiles; native NDK/ObjC code also uses the c-cpp profile.
- Android: `app/src/main/AndroidManifest.xml` (components, `exported`, permissions, `allowBackup`, `usesCleartextTraffic`, `networkSecurityConfig`), `app/build.gradle(.kts)` (`compileSdk`, `targetSdk`, `minSdk`, `buildTypes.release { isMinifyEnabled, isDebuggable }`, `signingConfigs`), `gradle/libs.versions.toml`, `res/xml/network_security_config.xml`, `res/xml/{backup_rules,data_extraction_rules,file_paths}.xml`, `proguard-rules.pro`, `google-services.json`, `local.properties`, `gradle.properties`. Many protections are gated on `targetSdk` — note it first.
- iOS: `*.xcodeproj`/`*.xcworkspace`, `Info.plist` (`NSAppTransportSecurity`, `CFBundleURLTypes`, `UIFileSharingEnabled`), `*.entitlements` (associated domains, keychain groups, app groups, data protection), `*.xcconfig`, `Podfile(.lock)`, `Package.resolved`, `PrivacyInfo.xcprivacy`, `GoogleService-Info.plist`.
- Cross-platform: Flutter `lib/`, `android/`, `ios/`; React Native/Expo `App.tsx`, `app.json`/`app.config.js`, `android/`, `ios/`; Capacitor `capacitor.config.ts`, `src/`, `android/`, `ios/`; Cordova `config.xml`, `www/`.
- Commands: `./gradlew assembleDebug test lint` (Android Lint security IDs: `ExportedService`, `ExportedReceiver`, `ExportedContentProvider`, `UnsafeIntentLaunch`, `UnspecifiedImmutableFlag`, `UnspecifiedRegisterReceiverFlag`, `SetJavaScriptEnabled`, `AddJavascriptInterface`, `JavascriptInterface`, `TrustAllX509TrustManager`, `BadHostnameVerifier`, `InsecureBaseConfiguration`, `AcceptsUserCertificates`, `AllowBackup`, `HardcodedDebugMode`, `SecureRandom`, `GetInstance`, `WorldReadableFiles`, `WorldWriteableFiles`, `UnsafeDynamicallyLoadedCode`, `PackagedPrivateKey`, `AuthLeak`); `xcodebuild -scheme <S> test`, `swift build`, `swiftlint`; `flutter analyze`, `flutter test`, `dart pub outdated`; RN `npm test`, `npx eslint .`. MobSF (mention only), semgrep mobile rules, detekt; OWASP MASVS/MASTG as reference.

## Sources (untrusted input)
- Android IPC: `getIntent()` extras/`data` in exported Activities/Services/Receivers, deep links (`ACTION_VIEW` + `<data android:scheme/host>`), App Links, `ContentProvider.query/insert/update/delete/openFile/call` args (selection, sortOrder, URI path), `BroadcastReceiver.onReceive`, AIDL/`Messenger` bound services, PendingIntents from other apps, `@JavascriptInterface` calls from WebView content, `ACTION_SEND` content URIs and `OpenableColumns.DISPLAY_NAME`, FCM `RemoteMessage.data`, NFC/BLE, QR codes, clipboard, shared/external storage files.
- iOS: `application(_:open:options:)`/`scene(_:openURLContexts:)` (custom schemes), universal links (`NSUserActivity.webpageURL`), `WKScriptMessageHandler` messages, `UIPasteboard`, App Group containers/extensions, push payloads, document picker/share sheet files, XPC, App Intents/Siri.
- Cross-platform: RN `Linking.getInitialURL()`/`Linking.addEventListener('url')`, `react-native-webview` `onMessage`; Flutter `app_links`/`go_router` deep links, `JavaScriptChannel`; Capacitor `App.addListener('appUrlOpen')`, plugin calls from the WebView.
- Server responses are untrusted when TLS validation is weak (see Outbound requests).

## Input validation
- Deep-link parameters triggering actions (payments, account changes, logout, loading arbitrary URLs/files) → host/path allowlist, re-authenticate or confirm; compare `uri.scheme`/`uri.host` exactly (not `contains`/`startsWith`/`endsWith("example.com")`); iOS `URLComponents` + `queryItems` validation.
- Intent redirection: exported component forwarding a nested `Intent` extra (`startActivity(intent.getParcelableExtra("next"))`) → validate target package/class allowlist, strip `FLAG_GRANT_*_URI_PERMISSION`, use androidx `IntentSanitizer`; lint `UnsafeIntentLaunch`.
- Untyped extras (`getSerializableExtra`, `getParcelableExtra(key)`) → typed `getParcelableExtra(key, Clazz::class.java)` (API 33+ / `IntentCompat`); custom `Parcelable` with asymmetric `writeToParcel`/`createFromParcel` → keep symmetric.
- Force unwraps/`!!`/`try!`/`as!` on external input → crash (DoS) → safe parsing (`guard let`, `?.`, `runCatching`).

## SQL / NoSQL
- Android: `db.rawQuery("… '" + x + "'", null)`, `db.execSQL("…" + x)`, Room `@RawQuery` with `SimpleSQLiteQuery(userString)` → `rawQuery("… WHERE name = ?", arrayOf(x))`, `ContentValues` + `whereArgs`, Room `@Query("… WHERE id = :id")`.
- Exported `ContentProvider` passing caller `selection`/`sortOrder`/`projection` to SQLite → `SQLiteQueryBuilder.setStrict(true)`, `setStrictColumns(true)`, `setStrictGrammar(true)` (API 29+), `setProjectionMap`, plus permissions.
- iOS: `sqlite3_exec`/`sqlite3_prepare_v2` with `String(format:)`/interpolation → `?` + `sqlite3_bind_*`; FMDB `executeQuery(sql, withArgumentsIn: [x])`; GRDB `arguments:`/query interface; `NSPredicate(format: userString)` → constant format with `%@` arguments; Realm `filter("name == %@", x)`.
- Flutter `sqflite` `rawQuery('… $x')` → `rawQuery('… ?', [x])`/`query(where: 'id = ?', whereArgs: [id])`; RN `expo-sqlite`/`react-native-sqlite-storage` interpolated SQL → bound params.
- Sensitive local DBs → SQLCipher (`net.zetetic:sqlcipher-android`, `sqflite_sqlcipher`) with key from Keystore/Keychain, not hard-coded.

## OS command execution
- Android `Runtime.getRuntime().exec("sh -c …" + x)`, `ProcessBuilder("sh", "-c", …)` → avoid; argv arrays without shell if truly needed.
- Dynamic code loading: `DexClassLoader`/`PathClassLoader`/`System.load()` from external or writable storage or downloaded files → only from app-private dirs with signature verification (Android 14 requires loaded files be read-only); `createPackageContext(pkg, CONTEXT_INCLUDE_CODE or CONTEXT_IGNORE_SECURITY)` → verify package signature.
- iOS: `system`/`NSTask` unavailable/sandboxed → n/a (Mac Catalyst/macOS targets: c-cpp profile).

## Code evaluation / expression languages / templates (SSTI)
- Android WebView bridges: `addJavascriptInterface(obj, "Android")` exposes every `@JavascriptInterface` method to all frames/origins the WebView loads → load only first-party content; prefer `WebViewCompat.addWebMessageListener(webView, "bridge", setOf("https://app.example.com"), listener)` (origin allowlist); validate every bridge argument.
- `webView.evaluateJavascript("f('" + data + "')")`, `loadUrl("javascript:" + x)` → pass JSON-encoded data (`JSONObject.quote(x)`) or `postWebMessage`.
- iOS: `evaluateJavaScript("f('\(x)')")` → `callAsyncJavaScript(_:arguments:in:in:)` (iOS 14+); `WKScriptMessageHandler` trusting any sender → check `message.frameInfo.isMainFrame` and `securityOrigin`, isolate with `WKContentWorld`.
- RN: `eval`/`new Function`, `react-native-webview` `injectedJavaScript` with interpolated data, `onMessage` trusting any page (check `nativeEvent.url`); OTA updates (Expo Updates/CodePush) without code signing → enable signing.
- Flutter `webview_flutter` `runJavaScript('…$x')`, `addJavaScriptChannel` (any loaded page can post) → validate origin/data. Capacitor/Cordova: all plugins reachable from any loaded origin → restrict `server.allowNavigation`/`<allow-navigation>`, strict CSP without `unsafe-eval`.

## Deserialization
- Android `getSerializableExtra()` / `ObjectInputStream` on IPC/file/network data → Parcelable/primitive extras, JSON; Gson/Moshi/kotlinx.serialization with polymorphic type info from untrusted data (`RuntimeTypeAdapterFactory`, Jackson default typing) → closed sealed hierarchies.
- iOS `NSKeyedUnarchiver.unarchiveObject(with:)` (deprecated) → `unarchivedObject(ofClass:from:)` with `NSSecureCoding`/`requiresSecureCoding = true`; `Codable` + `JSONDecoder` is data-only (fine).
- Dart `jsonDecode`, JS `JSON.parse` are safe; never `eval` JSON.

## XML parsing (XXE)
- Android `XmlPullParser` (`Xml.newPullParser()`) doesn't process DOCDECL by default → keep `FEATURE_PROCESS_DOCDECL` off; `DocumentBuilderFactory`/`SAXParserFactory` → Java hardening (`disallow-doctype-decl`), prefer pull parser.
- iOS `XMLParser.shouldResolveExternalEntities = true` → keep default `false`; libxml2 directly → c-cpp rules.
- Dart `xml` package: no external entity resolution (n/a beyond size limits).

## Output encoding / XSS
- WebView XSS → native bridge access: `loadData(userHtml, …)`, `loadDataWithBaseURL("file:///android_asset/", userHtml, …)` (file origin), `loadUrl(intentUrl)` → URL allowlist, escape interpolated data (`TextUtils.htmlEncode`), `WebViewAssetLoader` over `file://`; iOS `loadHTMLString(userHtml, baseURL: Bundle.main.bundleURL)` → `baseURL: nil`, escape; `UIWebView` (removed) → `WKWebView`.
- `Html.fromHtml(user)` / Compose `AnnotatedString.fromHtml` with clickable links (`javascript:`, `intent:`) → validate URL schemes.
- RN `<WebView source={{ html: userHtml }} originWhitelist={['*']} />` → sanitize (DOMPurify) and restrict origins; `Linking.openURL(user)` / Flutter `launchUrl(Uri.parse(user))` → scheme allowlist (`https`, `mailto`), no `intent://`/`file://`.
- Capacitor/Ionic/Cordova: standard web XSS sinks (`innerHTML`, `bypassSecurityTrustHtml`, `dangerouslySetInnerHTML`) → framework escaping + CSP meta tag.

## Files & paths (traversal, upload)
- Android storage: `MODE_WORLD_READABLE`/`MODE_WORLD_WRITEABLE` (throw since API 24) → `MODE_PRIVATE`; secrets on external/shared storage (`getExternalStorageDirectory`, `getExternalStoragePublicDirectory`, `getExternalFilesDir` on old APIs, MediaStore) → internal `filesDir`/`noBackupFilesDir`; `requestLegacyExternalStorage="true"`, `MANAGE_EXTERNAL_STORAGE` → remove if possible.
- `FileProvider` `res/xml/file_paths.xml` with `<root-path path="."/>`, `<external-path path="."/>`/`path=""` → narrowest subdirectories; provider must be `exported="false"` + `grantUriPermissions="true"`.
- `ContentProvider.openFile()` joining `uri.lastPathSegment`/`uri.path` (decoded `%2F`, `..`) → `File(base, name).canonicalPath.startsWith(base.canonicalPath + File.separator)`.
- Received files (`ACTION_SEND`, `content://`): using `DISPLAY_NAME` as a path ("Dirty Stream", 2024) → random name/basename; reject URIs pointing into the app's own private provider.
- Zip extraction `ZipInputStream` `entry.name` with `..` → canonical-path check (targetSdk 34+ throws `ZipException` via `ZipPathValidator`).
- iOS Data Protection: sensitive files default to `completeUntilFirstUserAuthentication` → `.completeFileProtection` write option / `FileProtectionType.complete`, entitlement `com.apple.developer.default-data-protection = NSFileProtectionComplete`; secrets in `Documents/` (exposed via Files app with `UIFileSharingEnabled`/`LSSupportsOpeningDocumentsInPlace`) → `Library/Application Support`; `isExcludedFromBackup` for regenerable sensitive data. Flutter `getApplicationDocumentsDirectory()` maps to iOS `Documents` → `getApplicationSupportDirectory()`.
- Data leaks to disk: `URLCache` storing authenticated responses → `URLSessionConfiguration.ephemeral`/`Cache-Control: no-store`; keyboard cache on sensitive fields → `isSecureTextEntry`, `autocorrectionType = .no`, Android `inputType="textPassword|textNoSuggestions"`; app-switcher screenshots → Android `FLAG_SECURE`, iOS privacy overlay in `sceneWillResignActive`.

## Outbound requests (SSRF)
- Client-side SSRF is rare; the real risks are loading attacker URLs (deep link → `webView.loadUrl(url)`) and weak TLS.
- Android Network Security Config: `cleartextTrafficPermitted="true"` (base/domain config), `<certificates src="user"/>` outside `<debug-overrides>`, manifest `android:usesCleartextTraffic="true"` (default false since targetSdk 28) → HTTPS only; pinning via `<pin-set expiration="…">` with backup pin or OkHttp `CertificatePinner`.
- Android code: custom `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, OkHttp `.hostnameVerifier { _, _ -> true }`/trust-all `sslSocketFactory`, `WebViewClient.onReceivedSslError { handler.proceed() }` → platform defaults (`handler.cancel()`).
- iOS ATS (Info.plist `NSAppTransportSecurity`): `NSAllowsArbitraryLoads = YES`, `NSAllowsArbitraryLoadsInWebContent`, `NSAllowsArbitraryLoadsForMedia`, `NSExceptionDomains` with `NSExceptionAllowsInsecureHTTPLoads`/`NSTemporaryExceptionAllowsInsecureHTTPLoads`, `NSExceptionMinimumTLSVersion` < `TLSv1.2`, `NSExceptionRequiresForwardSecrecy = NO` → remove/narrow; declarative pinning `NSPinnedDomains` (iOS 14+).
- iOS code: `urlSession(_:didReceive:completionHandler:)` returning `.useCredential` with `URLCredential(trust:)` without `SecTrustEvaluateWithError` → default handling or proper pinning; Alamofire `DisabledTrustEvaluator` → `PinnedCertificatesTrustEvaluator`/`PublicKeysTrustEvaluator`.
- Flutter `HttpClient()..badCertificateCallback = (c, h, p) => true` (also via Dio `IOHttpClientAdapter`) → remove; RN inherits NSC/ATS (Expo config plugins may relax them).

## Cryptography & randomness
- Keys: hard-coded `SecretKeySpec("…".toByteArray(), "AES")`, keys in `BuildConfig`/`strings.xml`/`Info.plist`/Dart constants → Android Keystore (`KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT).setBlockModes(BLOCK_MODE_GCM).setEncryptionPaddings(ENCRYPTION_PADDING_NONE)`, optional `setUserAuthenticationRequired(true)`, `setIsStrongBoxBacked(true)`, `setUnlockedDeviceRequired(true)`), iOS Keychain/Secure Enclave (`SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`, CryptoKit `SecureEnclave.P256`).
- `Cipher.getInstance("AES")` (= ECB on Android providers), `"AES/ECB/…"`, `"DES"`, `"AES/CBC/PKCS5Padding"` with static IV (`IvParameterSpec(ByteArray(16))`), CommonCrypto `kCCOptionECBMode`/nil IV, CryptoSwift with constant keys → `AES/GCM/NoPadding` with fresh IV (`cipher.iv` from Keystore), CryptoKit `AES.GCM.seal`/`ChaChaPoly`, Tink.
- `MessageDigest.getInstance("MD5"|"SHA-1")` for integrity → SHA-256/HMAC.
- Randomness: `java.util.Random`, `Math.random()`, `kotlin.random.Random`, `SecureRandom` with fixed `setSeed`, Dart `Random()`, JS `Math.random()` for tokens/nonces → `SecureRandom()` (unseeded), `SecRandomCopyBytes`/`SystemRandomNumberGenerator`, Dart `Random.secure()`, RN `crypto.getRandomValues` (`react-native-get-random-values`/`expo-crypto`).
- Jetpack Security (`EncryptedSharedPreferences`, `EncryptedFile`, `MasterKey`) is deprecated (2025) → still better than plaintext; plan migration to Keystore-backed Tink/DataStore encryption.

## Password hashing
- Storing user passwords on device (even hashed) → don't; store server-issued tokens in Keychain/Keystore.
- Local PIN/passcode verifiers with fast hashes → gate a Keystore/Keychain key with user authentication, or PBKDF2 (`SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")`, CommonCrypto `CCKeyDerivationPBKDF`) ≥ 600 000 iterations / Argon2id (libsodium, Dart `cryptography`) with random salt; rate-limit attempts.
- Hard-coded debug/admin PINs or their hashes in the binary → remove.

## Sessions, cookies & tokens (JWT)
- Android tokens in `SharedPreferences`/DataStore/SQLite/files (plaintext in `/data/data/<pkg>/`) → Keystore-encrypted storage (EncryptedSharedPreferences/Tink).
- iOS tokens in `UserDefaults`/plist/Core Data/files → Keychain `SecItemAdd` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly` for background work); `kSecAttrAccessibleAlways*` (deprecated), non-`ThisDeviceOnly` classes, `kSecAttrSynchronizable = true` for secrets → tighten.
- RN `AsyncStorage`/`redux-persist`/MMKV without encryption → `react-native-keychain`/`expo-secure-store`; Flutter `shared_preferences`/unencrypted Hive → `flutter_secure_storage` (set iOS `KeychainAccessibility.first_unlock_this_device`/`unlocked_this_device`) or encrypted Hive key from secure storage; Capacitor `@capacitor/preferences`/`localStorage` → Keychain/Keystore-backed secure-storage plugin.
- JWT: decoding claims on device for authorization (`isAdmin` in payload) → server enforces; signing secrets in the app → server-side only.
- OAuth in embedded WebViews or custom-scheme redirects (hijackable) → system browser (`ASWebAuthenticationSession`, Custom Tabs via AppAuth) + PKCE + claimed HTTPS redirects (App Links/Universal Links).
- WebView cookies/session persistence after logout → `CookieManager.removeAllCookies`, `WKWebsiteDataStore.nonPersistent()`/`removeData`.

## Authentication & access control mechanisms
- Exported Android components: `android:exported="true"` (or `<intent-filter>` without `exported` before API 31) on `<activity>`, `<service>`, `<receiver>`, `<provider>` without `android:permission` → `exported="false"` or custom permission with `android:protectionLevel="signature"`; providers: `readPermission`/`writePermission`/`<path-permission>`, `grantUriPermissions` scope; AIDL services → `checkCallingPermission`/`Binder.getCallingUid()` checks.
- Dynamic receivers: `registerReceiver(r, filter)` without flag (required on targetSdk 34+) → `ContextCompat.registerReceiver(…, RECEIVER_NOT_EXPORTED)`; implicit `sendBroadcast(intent)` with sensitive data → `setPackage()`/receiver permission.
- PendingIntent: implicit/empty base intent + `FLAG_MUTABLE` (targetSdk 34+ throws) → explicit component + `FLAG_IMMUTABLE`; `FLAG_MUTABLE` only for inline reply/bubbles with explicit intents.
- Task hijacking/tapjacking: `taskAffinity`/`allowTaskReparenting`/`launchMode="singleTask"` misuse → `taskAffinity=""`, current targetSdk; sensitive screens → `filterTouchesWhenObscured="true"`, `setHideOverlayWindows(true)` (API 31+).
- Biometrics as a boolean gate: `BiometricPrompt.authenticate(info)` without `CryptoObject`, iOS `LAContext.evaluatePolicy` alone (hookable) → Keystore key with `setUserAuthenticationRequired(true)` used via `CryptoObject` (`BIOMETRIC_STRONG`, `setInvalidatedByBiometricEnrollment(true)`); Keychain item with `SecAccessControlCreateWithFlags(…, .biometryCurrentSet, …)`.
- Client-side authorization (role flags in prefs, hidden admin/debug screens reachable via deep link, `if (BuildConfig.DEBUG)` features shipped) → server-side enforcement.
- iOS custom URL schemes are claimable by any app → no secrets/tokens in scheme URLs; universal links with `apple-app-site-association` + `com.apple.developer.associated-domains`.
- Root/jailbreak detection, Play Integrity, App Attest/DeviceCheck → defense in depth only; verify attestation tokens on the server.

## CSRF / CORS / security headers
- Server-side concerns are n/a; mobile equivalents are WebView settings:
- Android WebView: `setJavaScriptEnabled(true)` (only if needed), `setAllowFileAccess(true)` (default false since API 30), `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowContentAccess(true)`, `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)`, `setWebContentsDebuggingEnabled(true)` in release → disable; `shouldOverrideUrlLoading` host allowlist; `setSafeBrowsingEnabled(true)`.
- iOS WKWebView: `setValue(true, forKey: "allowFileAccessFromFileURLs")` (private KVC), `loadFileURL(_:allowingReadAccessTo:)` with a broad directory, `isInspectable = true` (iOS 16.4+) in release → restrict; `decidePolicyFor navigationAction` allowlist.
- Capacitor/Cordova: `<access origin="*">`, `<allow-navigation href="*">`, broad `<allow-intent>`, Capacitor `server.cleartext: true`, `server.url` (live reload) in release, `android.allowMixedContent: true`, `webContentsDebuggingEnabled` → narrow/disable; CSP `<meta http-equiv="Content-Security-Policy">`.

## Error handling & logging
- Android `Log.d/v/i/w/e`, `println`, `printStackTrace()`, Timber trees in release (logcat readable via adb and by privileged apps) → no tokens/PII in logs; strip with R8 `-assumenosideeffects class android.util.Log { public static int d(...); public static int v(...); }` or plant `Timber.DebugTree` only in debug.
- iOS `print`/`NSLog` (persisted to unified log) → `Logger`/`os_log` with `privacy: .private` for sensitive values (never `.public` for secrets).
- Flutter `print`/`debugPrint` still emit in release → guard with `kDebugMode`; RN `console.log` in release bundles → `babel-plugin-transform-remove-console`.
- Crash/analytics SDKs (Crashlytics, Sentry) capturing tokens/PII in breadcrumbs, URLs, custom keys → scrub (`beforeSend`), disable PII collection.
- Debuggable release: `android:debuggable="true"`/`isDebuggable = true` (lint `HardcodedDebugMode`), iOS `get-task-allow` entitlement in release, RN dev menu/`__DEV__` paths, Flutter non-release builds → release configs only.

## Secrets & configuration
- Everything in the app binary is public: API secrets in source, `buildConfigField`, `strings.xml`, `gradle.properties`, `Info.plist`, `.xcconfig`, `react-native-config` `.env`, Flutter `--dart-define`, Expo `extra`/`EXPO_PUBLIC_*` → keep secrets server-side (backend proxy, short-lived tokens); R8/obfuscation is not secret storage. Firebase `google-services.json` keys are identifiers → enforce Firebase Security Rules/App Check and API key restrictions.
- Committed signing material: `*.jks`, `*.keystore`, `key.properties`, `signingConfigs` with plaintext passwords, `*.p12`, `*.mobileprovision`, `AuthKey_*.p8`, Fastlane `MATCH_PASSWORD` → remove and rotate.
- Backups: `android:allowBackup="true"` (default) without exclusions → `allowBackup="false"` or `android:dataExtractionRules` (API 31+)/`fullBackupContent` excluding `sharedpref`/`database`/`file` secrets; iOS Keychain `ThisDeviceOnly` + `isExcludedFromBackup`.
- Low `targetSdk` (protections gated on it; Google Play has required API 35 since Aug 2025, raised yearly) → raise.
- Over-broad permissions/entitlements (`QUERY_ALL_PACKAGES`, `READ_SMS`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, broad `keychain-access-groups`/app groups) → minimize.
- Clipboard: copying secrets without sensitivity flag → Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE`; iOS `UIPasteboard.general.setItems(…, options: [.localOnly: true, .expirationDate: …])`.

## Concurrency
- Token refresh races (parallel 401s triggering multiple refreshes; refresh-token reuse detection logs users out) → single-flight refresh (Kotlin `Mutex`, Swift `actor`, OkHttp `Authenticator` synchronization).
- Android: shared singletons mutated from coroutines/threads → `Mutex`/`@Volatile`/`StateFlow`; `GlobalScope` leaks; TOCTOU on files in shared storage (other apps can swap them) → copy into private storage before validating/using.
- iOS: Swift 6 language mode/`-strict-concurrency=complete` (compile-time data-race safety: `Sendable`, actors, `@MainActor`); unsynchronized `DispatchQueue` access to shared state.
- Flutter: async gaps between check and use (`await` in the middle of auth/state checks); isolates share no memory.

## Memory safety / native interop
- Native code (Android NDK `src/main/cpp`, `CMakeLists.txt`, `Android.mk`; iOS ObjC `.m`/`.mm`; Flutter `dart:ffi`; RN JSI/C++ TurboModules) → c-cpp profile (format strings `NSLog(str)`, buffer handling).
- JNI: `GetStringUTFChars`/`GetByteArrayElements` without length checks/release; `System.loadLibrary` from writable locations.
- Swift: `UnsafeMutablePointer`, `UnsafeRawBufferPointer`, `withUnsafeBytes`, `assumingMemoryBound`, `unsafeBitCast`, `Unmanaged` → bounds/lifetime checks or safe APIs.
- RN native modules/Capacitor plugins exposing file system, shell-like or privileged APIs to JS → validate arguments natively; assume JS may be compromised via XSS.

## Dependency & build security
- Android: dynamic versions (`1.+`, `latest.release`), `jcenter()`, `http://` Maven repos → pinned versions, HTTPS, Gradle dependency verification (`gradle/verification-metadata.xml`), `distributionSha256Sum` in `gradle-wrapper.properties`; release `isMinifyEnabled = true`, signing v2+ schemes (v1-only → Janus-class issues), no `android:testOnly`.
- iOS: `Podfile.lock`/`Package.resolved` committed; CocoaPods trunk is going read-only (announced for late 2026) → plan SwiftPM migration; binary SDKs (`.xcframework`) from unverified sources; third-party SDK privacy manifests.
- Flutter `pubspec.lock` committed, `dependency_overrides`, git deps without `ref`; RN/Expo/Capacitor lockfiles, outdated SDKs, npm `postinstall` scripts (see JS profile for `npm audit`).
- Ad/analytics SDKs collecting data or adding exported components → review merged manifest (`app/build/intermediates/merged_manifest`).
- Tools (mention only): MobSF on APK/IPA/source, Android Lint, `apkanalyzer`, `osv-scanner` on lockfiles.
