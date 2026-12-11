---
id: MOB
title: Mobile Client Security
version: 1.1
applies_when: Mobile app code is present — Android (AndroidManifest.xml, Kotlin/Java with android.*), iOS (Info.plist, Swift/Objective-C, *.xcodeproj), Flutter (pubspec.yaml + lib/*.dart), React Native, Xamarin/.NET MAUI, Ionic/Capacitor/Cordova.
course_refs: L10 FunnyMoney exercise (business/security goals, assets, DFD, threat agents, threats T1–T23, requirements R1–R16, Notes sheet); L06 S06-25 (certificate warnings), S06-27/28 (keys in binaries, root/jailbreak detection, obfuscation), S06-29/30 (don't trust input and services); L04 P1 s.8 and App s.27-31 (mobile apps use REST APIs; underprotected APIs; "don't assume the attacker won't find out how the API works"); L07 JSSE certificate validation; L09 token storage and client XSS; L11 risk rating
standards: OWASP MASVS v2.1.0 (STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY-1..4); OWASP MASWE (weakness ids per check); OWASP MASTG v2.0.0 profiles L1/L2/R/P; OWASP Mobile Top 10 2024 (M1-M10, incl. M2 supply chain, M6 privacy); OWASP A08:2025 Software or Data Integrity Failures (A08:2021); CWE-922; CWE-312; CWE-926; CWE-295; CWE-602; CWE-494; CWE-359
---

# Mobile Client Security

## Mindset
The course treats mobile apps through the **FunnyMoney** mobile-banking exercise (L10): a banking
app and an authorization app on a device the attacker may hold (stolen or borrowed phone), next to
other — possibly malicious — apps (a "harmless-looking game" from the Play Store), talking over
networks the attacker may control. Everything shipped in the app is readable and modifiable by the
attacker: "Hiding a secret such as a cryptographic key in a code binary is virtually impossible",
root/jailbreak detection fails, obfuscation only raises the effort, and "virtually any security
mechanism integrated in software components that are installed on the device of users ... can be
defeated" (S06-27/28). Hence the **backend must enforce every security decision**; mobile apps that
use REST APIs are as attackable as web apps (L04 P1 s.8, App s.31). The non-obvious FunnyMoney
threats are the model for this module: T8 — SharedPreferences look "perfectly" app-private, yet a
local root exploit reads plaintext credentials; T12 — HTTPS "in its standard configuration is often
considered secure", but fake certificates or a compromised CA break it → no option to accept invalid
certificates **plus** pinning (R11); T15 — inter-app communication via URL schemes can be
intercepted → bind each confirmation to the request with a fresh nonce (R13). The course also lists
user warnings (R1, R2, R5, R8, R9) as requirements — legitimate, but they are not technical controls
and never compensate a technical finding.

## Hunting method
1. **Identify platforms and layout**: `AndroidManifest.xml` in every source set (`src/main`,
   `src/debug`, `src/release`, flavors), `build.gradle(.kts)` `buildTypes`/`productFlavors`,
   `res/xml/network_security_config.xml`, `res/xml/backup_rules.xml`/`data_extraction_rules.xml`,
   `proguard-rules.pro`; iOS `Info.plist`, `*.entitlements`, `*.xcconfig`, build settings,
   `Podfile`/`Package.swift`; Flutter `pubspec.yaml`, `android/`, `ios/`, `lib/`; React Native
   `package.json`, `android/`, `ios/`, `.env` + `react-native-config`; Capacitor/Ionic
   `capacitor.config.*`, Cordova `config.xml`, `www/index.html`; MAUI `Platforms/*`, `MauiProgram.cs`.
2. **Build the mobile DFD like FunnyMoney** (exercise slide 7): app process(es) with their own files
   inside a trust boundary; data stores (preferences, databases, files, external storage,
   Keystore/Keychain, logs, backups, clipboard, WebView storage, caches); flows (backend API,
   third-party SDKs, IPC: intents, URL schemes, App/Universal Links, content providers, app groups,
   pasteboard); external entities (user, app store, other apps, physical inputs: QR codes, letters,
   camera, NFC). Mark which assets (credentials, tokens, keys, account data) live where.
3. **For each data store**: grep the storage APIs and check what is written (MOB-01/02/04/09).
4. **For each IPC flow**: is it exported/registered, interceptable, validated, bound to a request
   (MOB-05/06/13/14)?
5. **For each network flow**: cleartext, certificate validation, pinning, WebView behaviour
   (MOB-07/08).
6. **Release configuration**: debuggable, test hooks, logging stripped, obfuscation where required
   (MOB-10); `[added]` target/min SDK and update enforcement (MOB-15), dynamic code loading and OTA
   updates (MOB-16), permissions, identifiers, tracking SDKs and privacy declarations (MOB-17),
   overlay/accessibility/keyboard exposure (MOB-18), resilience controls where the threat model
   requires MAS-R (MOB-19).
7. **Cross-check the backend**: for every client-side check, find the server-side counterpart if the
   backend is in the repo; otherwise record an assumption and an open question (MOB-11).
8. **Rate with the FunnyMoney agents**: cyber criminals (malicious apps, phishing links to modified
   apps, MITM, root exploits — high investment for high-value apps) and thieves or acquaintances with
   physical access to the phone.

## Checks

### MOB-01 — Credentials, tokens and keys in insecure local storage

- **Classification:** K3 Security Features · STRIDE I, S · CWE-312, CWE-922, CWE-256 · OWASP M9:2024 Insecure Data Storage; MASVS-STORAGE-1 · *bug*; *flaw* if the design stores credentials without any secure-unlock concept (FunnyMoney R3/R4)
- **Tier:** P1 — plaintext tokens in prefs, very common
- **Course:** FunnyMoney T1 (spoof the customer with a borrowed/stolen, unlocked phone while credentials sit in SharedPreferences), T8 (read credentials from SharedPreferences via a root exploit — not obvious, Android docs suggest the file is app-private), T9 (adb on a stolen phone), Notes: also via backups (Google Drive/PC, phished account). R3: "Store customer ID and password on the device only in encrypted form and use a secure unlocking mechanism before allowing the banking app access to them" (control: encrypt in SharedPreferences, key in the Android Keystore, require biometric authentication before the key can be used) — works "because Keystore plus biometrics is enforced by secure hardware, even against root". R4 alternative: don't store credentials at all. L09: store tokens in the least-persistent storage that works.
- **Applies when:** the app stores credentials, session/refresh tokens, PINs, keys or other secrets locally.
- **Look for:**
  - Android: `getSharedPreferences(...).edit().putString("password"|"token"|"pin"|"secret"|"key", ...)`, `PreferenceManager.getDefaultSharedPreferences`, DataStore preferences with secrets, Room/SQLite tables with `password`/`token` columns, `openFileOutput(...)` writing credentials, `MODE_WORLD_READABLE|WRITEABLE`.
  - iOS: `UserDefaults.standard.set(token, forKey:)`, `NSUserDefaults`, plist/JSON files in `Documents`/`Library`, Core Data/SQLite plaintext, `NSKeyedArchiver` of credentials; Keychain items with `kSecAttrAccessibleAlways`/`AfterFirstUnlock` for high-value secrets, no `SecAccessControl` where biometric gating is required.
  - Flutter: `SharedPreferences.setString('token', ...)`, `GetStorage`, unencrypted `Hive` boxes (vs `flutter_secure_storage`, `HiveAesCipher` with a key from secure storage).
  - React Native: `AsyncStorage.setItem('token', ...)`, `MMKV` without `encryptionKey` (vs `react-native-keychain`, `expo-secure-store`).
  - Ionic/Capacitor/Cordova: `localStorage`/`@capacitor/preferences` for tokens (vs a secure-storage plugin backed by Keystore/Keychain).
  - Xamarin/MAUI: `Preferences.Set("token", ...)` (vs `SecureStorage.SetAsync`).
  - Anti-patterns: encryption key stored next to the ciphertext (same prefs file), key derived from a constant or the device ID, Base64/XOR "encryption".
- **Language hints:** Kotlin/Java `SharedPreferences`, `EncryptedSharedPreferences`, `KeyGenParameterSpec` · Swift `UserDefaults`, `SecItemAdd`, `kSecAttrAccessible*` · Dart `shared_preferences`, `flutter_secure_storage` · JS `AsyncStorage`, `react-native-keychain` · C# `Preferences`, `SecureStorage`.
- **Pass criteria:** secrets are not stored (R4), or stored only via Keystore/Keychain-backed secure storage, bound to user authentication for high-value apps (R3); no plaintext secrets in preferences, databases or files.
- **Verify before reporting:** what exactly is stored (a non-secret flag vs a token); whether an "encrypted" store uses a Keystore/Keychain key (`[added]` Jetpack `EncryptedSharedPreferences` is deprecated but still far better than plaintext); Keychain accessibility appropriate for the sensitivity. Generic client-side storage of web apps → DATA-09; MOB owns the mobile platform storage.
- **Secure pattern:** Android Keystore key `KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT).setBlockModes(BLOCK_MODE_GCM).setUserAuthenticationRequired(true)` + `BiometricPrompt` with a `CryptoObject`; iOS Keychain `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)`.
- **Insufficient fixes / anti-patterns:** relying on the app sandbox ("app-private", T8); encrypting with a hard-coded key (T5); root/jailbreak detection as the protection.
- **Rating hints:** banking/payment credentials in plaintext preferences → High (cyber criminals with root exploits, stolen phones, backups); session token of a low-value app → Medium/Low.
- **Fix constraints (for remediation tasks):** migrate existing stored secrets on app update (read old value, store securely, delete old); the R3-vs-R4 choice (biometric unlock vs re-entering credentials) is a product decision; verify on an emulator that preference/DB files no longer contain the values.

### MOB-02 — Sensitive data on external or shared storage

- **Classification:** K3 Security Features · STRIDE I, T, D · CWE-922, CWE-276, CWE-552 · OWASP M9:2024; MASVS-STORAGE-1 · typically a *bug*
- **Tier:** P2 — scoped storage reduces reach; still data exposure
- **Course:** FunnyMoney T21: "Read the customer-specific key from the external storage. By tricking the user into installing an app from the attacker which reads this data (can be done by every app that gets the corresponding permission)" — on Android 11+ `READ_EXTERNAL_STORAGE` gives only a subset, but `MANAGE_EXTERNAL_STORAGE` again gives full access; T22 (stolen phone/SD card); T18 (malicious app deletes/modifies the key → customer locked out). R14: "The customer-specific key must be stored in secure storage" (control: Android Keystore); R15 re-initialization at any time. Notes: a "truly obvious" threat.
- **Applies when:** the app writes files.
- **Look for:**
  - Android: `Environment.getExternalStorageDirectory()`, `getExternalStoragePublicDirectory`, `getExternalFilesDir()`/`getExternalCacheDir()` for secrets or account data, `MediaStore` inserts of statements/QR codes, `WRITE_EXTERNAL_STORAGE`/`MANAGE_EXTERNAL_STORAGE`, `android:requestLegacyExternalStorage="true"`, `FileProvider` paths `<root-path>` or `<external-path path=".">`.
  - iOS: `UIFileSharingEnabled`/`LSSupportsOpeningDocumentsInPlace` exposing `Documents`, app-group containers (`containerURL(forSecurityApplicationGroupIdentifier:)`) shared with extensions, named shared pasteboards.
  - Cross-platform: Flutter `getExternalStorageDirectory()`, React Native `react-native-fs` `ExternalDirectoryPath`/`DownloadDirectoryPath`, MAUI/Xamarin `Android.OS.Environment.ExternalStorageDirectory`.
- **Language hints:** see above; also `File(Environment.DIRECTORY_DOWNLOADS, ...)`.
- **Pass criteria:** keys, credentials and sensitive data only in internal app storage or Keystore/Keychain; user-initiated exports are explicit and minimal.
- **Verify before reporting:** `minSdkVersion`/`targetSdkVersion` (scoped storage behaviour); sensitivity of the data; whether the export is a deliberate user action (then Low).
- **Secure pattern:** `context.filesDir`/`noBackupFilesDir`, Keystore for keys, Storage Access Framework/share sheet for user exports.
- **Insufficient fixes / anti-patterns:** "obscure" file names on external storage; encrypting with a key stored next to the file.
- **Rating hints:** keys or credentials on external storage → High (any app with the permission); user-exported statements → Low.
- **Fix constraints (for remediation tasks):** migrate and delete existing external copies; keep the export feature via SAF/share sheet; provide re-initialization (R15) if keys are moved.

### MOB-03 — Hard-coded secrets and privileged keys in the app package

- **Classification:** K3 Security Features · STRIDE I, S, E · CWE-798, CWE-321, CWE-656 · OWASP M1:2024 Improper Credential Usage; MASVS-CRYPTO-2 · *flaw* (the design relies on a client-held secret)
- **Tier:** P1 — embedded secrets trivially extracted from package
- **Course:** FunnyMoney T5: "Read the key to encrypt the logged data from the app code. By decompiling it and getting it from the source code" → R6 obfuscation only increases the reverse-engineering effort. S06-27: "Hiding a secret such as a cryptographic key in a code binary is virtually impossible (e.g., search for randomness)"; publication test. App s.31: attackers reverse-engineer the client to learn the API.
- **Applies when:** always for mobile apps.
- **Look for:**
  - Android: `res/values/strings.xml`, `gradle.properties`/`local.properties` injected via `buildConfigField "String", "API_SECRET", ...`, `BuildConfig.*`, `res/raw/*.pem|*.p12|*.bks`, `assets/*.json|*.env`, `const val SECRET`, `private static final String KEY`, byte-array keys, NDK `native-lib.cpp` returning keys (still extractable).
  - iOS: custom `Info.plist` keys, `*.xcconfig`, `let apiSecret = "..."`, `GoogleService-Info.plist` (identifier, usually fine), embedded certificates/private keys.
  - Flutter: `--dart-define` secrets, `.env` bundled via `flutter_dotenv` (`assets: - .env`), `lib/constants.dart`.
  - React Native: `react-native-config` `.env` (inlined into the JS bundle), `app.json`/`app.config.js` `extra`; Ionic `environment.prod.ts`; MAUI embedded `appsettings.json`.
  - What the secret grants: backend admin/API secrets, HMAC request-signing keys, a shared key encrypting local data of all users (T5), cloud credentials (AWS access keys, Firebase service accounts, Twilio, `sk_live_` Stripe keys), OAuth client secrets in public clients, private keys.
- **Language hints:** grep `(api|secret|private|client)_?(key|secret|token)`, `AKIA[0-9A-Z]{16}`, `-----BEGIN .*PRIVATE KEY-----`, `sk_live_`, `AIza[0-9A-Za-z_-]{35}`.
- **Pass criteria:** no secret whose disclosure grants more than any app user already has; per-user/per-device secrets are provisioned at runtime and kept in Keystore/Keychain; server-side controls do not rely on an app secret.
- **Verify before reporting:** distinguish public identifiers by design (`[added]` restricted Google Maps key, Firebase web API key, Supabase `anon` key, Stripe publishable `pk_` key → Info, check restrictions) from real secrets; what an attacker can do with it. Never copy full secret values into the finding (redact). Generic secrets in web clients → DATA-14; key handling in crypto code → CRYPTO-04. `[added]` BaaS public keys are public by design — the control is the backend rules → CFG-15. Model-provider API keys in the app: reported under AI-04 when the AI module applies.
- **Secure pattern:** move secret-requiring operations to the backend; per-device keys created in the Keystore/Secure Enclave at enrolment; OAuth public client with PKCE instead of a client secret `[added]`.
- **Insufficient fixes / anti-patterns:** obfuscation (ProGuard/R8, DexGuard, string encryption) as the fix — the course's R6 is an additional measure only; hiding keys in native code; splitting keys.
- **Rating hints:** shared key protecting all users' data (T5) → High; cloud admin credentials → Critical; restricted public identifiers → Info.
- **Fix constraints (for remediation tasks):** rotate leaked secrets (manual step); keep old app versions working during a deprecation window or force update; coordinate backend changes.

### MOB-04 — Sensitive data in device logs and debug output

- **Classification:** K3 Security Features (sensitive data in logs) · STRIDE I · CWE-532 · OWASP M9:2024; MASVS-STORAGE-2 · typically a *bug*
- **Tier:** P2 — logcat access limited; needs device access
- **Course:** FunnyMoney T10: "Read the stored requests in Logcat. By borrowing / stealing the smartphone of a customer and using adb", T11 (via root exploit); DFD data store "Logcat" with flow "Read / Write Encrypted Requests" (encrypted with the hard-coded key of T5). R10: "Sensitive data must not be logged on the device (credentials, payment data, account information,...)"; Notes: logging this for diagnostics "makes no sense, because developers would see sensitive data".
- **Applies when:** always for mobile apps.
- **Look for:**
  - Android: `Log.v/d/i/w/e/wtf(` with request/response bodies, tokens, PINs, account numbers; `System.out.println`, `printStackTrace()`; Timber trees planted in release; OkHttp `HttpLoggingInterceptor().setLevel(Level.BODY|HEADERS)` without a debug guard.
  - iOS: `NSLog`, `print`, `debugPrint`, `dump`, `os_log("%{public}@", token)`, Alamofire/URLSession logging of bodies.
  - Flutter: `print`, `debugPrint`, `log()`, Dio `LogInterceptor(requestBody: true, responseBody: true)`.
  - React Native: `console.log` (kept in release builds unless removed, e.g. `babel-plugin-transform-remove-console`), Reactotron/Flipper in release.
  - Xamarin/MAUI: `Console.WriteLine`, `Debug.WriteLine` with secrets.
  - `[added]` Crash/analytics SDKs receiving sensitive data: Crashlytics `setCustomKey`/`log`, Sentry breadcrumbs with bodies, analytics events with PII.
- **Language hints:** see above.
- **Pass criteria:** no sensitive data is logged in release builds; logging is stripped or guarded (`BuildConfig.DEBUG`, `kDebugMode`, `__DEV__`, `#if DEBUG`); network body logging only in debug.
- **Verify before reporting:** that guards really exclude release builds; `[added]` R8 rules `-assumenosideeffects class android.util.Log { ... }`. Since Android 4.1 other apps cannot read the system log, so the attack needs adb/physical access/root (FunnyMoney T10/T11) — likelihood medium; crash/analytics backends widen the audience. Server-side logging → ERR-04/DATA-11.
- **Secure pattern:** a logging facade that is a no-op in release; redaction of tokens/PII; no request/response body logging outside debug builds.
- **Insufficient fixes / anti-patterns:** "encrypting" log lines with a hard-coded key (T5 + T10).
- **Rating hints:** credentials or payment data in logs of a banking app → Medium/High; minor PII → Low.
- **Fix constraints (for remediation tasks):** keep debug diagnostics behind debug-only guards; keep correlation IDs; verify the release build output has no such log lines.

### MOB-05 — Exported Android components, intents and content providers

- **Classification:** K7 Encapsulation · STRIDE S, T, I, E · CWE-926, CWE-927, CWE-925 · OWASP M8:2024 Security Misconfiguration; MASVS-PLATFORM-1 · *bug* (or *flaw* if the IPC design exposes sensitive actions)
- **Tier:** P1 — exported components, manifest-grep, frequently exploited
- **Course:** FunnyMoney DFD: a trust boundary encloses each app with its own files only — other apps are outside and untrusted; threat agents deliver "an app from the attacker" (T14, T15, T18, T21); R7: validate all received data incl. inter-app communication. S06-29: don't trust input. Android component specifics are `[added]`.
- **Applies when:** Android code (native, Flutter, React Native, MAUI, Capacitor/Cordova Android projects).
- **Look for:**
  - Manifest: `android:exported="true"` on `<activity>`, `<service>`, `<receiver>`, `<provider>` that perform sensitive actions or return data; components with `<intent-filter>` (exported by default before targetSdk 31); missing `android:permission`, or custom permissions with `protectionLevel="normal|dangerous"` where `signature` is needed.
  - Content providers: `grantUriPermissions="true"` with broad paths, `query()` building SQL from `selection`/URI segments, `openFile()` resolving paths from the URI (traversal), `FileProvider` `<root-path>`.
  - Broadcasts: `registerReceiver(...)` without permission / with `RECEIVER_EXPORTED`, `sendBroadcast(intent)` with sensitive extras and no permission (implicit), sticky broadcasts.
  - Intents: implicit intents carrying tokens/account data (`startActivity`, `startService`), mutable `PendingIntent` (`FLAG_MUTABLE`) wrapping implicit intents, `setResult` returning sensitive data to any caller, activities acting on `getIntent().getStringExtra(...)` (load URL, start transfer, change settings) without validation or user confirmation.
  - `[added]` Task hijacking: `taskAffinity`/`launchMode="singleTask"` misuse (StrandHogg).
  - `[added]` Intent redirection (MASWE-0032): an exported component takes a nested `Intent` from extras (`getParcelableExtra("next_intent")`) and passes it to `startActivity`/`startService`/`setResult` — the attacker reaches non-exported components or gains URI grants; dynamic receivers on API 34+ registered without `RECEIVER_NOT_EXPORTED`; `PendingIntent` created without `FLAG_IMMUTABLE` (required unless mutability is needed, targetSdk ≥ 31).
- **Language hints:** `AndroidManifest.xml`; Kotlin/Java `Intent`, `PendingIntent.getActivity(...)`, `ContentProvider`, `BroadcastReceiver`; plugins that add components (check merged-manifest output if present in the repo).
- **Pass criteria:** only intentionally public components are exported; IPC between own apps uses explicit intents and signature permissions; all IPC input is validated (R7); no sensitive data in implicit intents or unprotected broadcasts.
- **Verify before reporting:** library-contributed components (merged manifest); the launcher activity must be exported (normal). Injection via provider queries is rated as SQLi by INJ — MOB files the exposure.
- **Secure pattern:** `android:exported="false"` by default; `android:permission="com.example.permission.X"` with `protectionLevel="signature"`; explicit intents (`setPackage`/`setClassName`); `PendingIntent.FLAG_IMMUTABLE`; validate extras and require in-app confirmation for state-changing actions.
- **Insufficient fixes / anti-patterns:** checking the caller's package name string only (`getCallingPackage()` can be absent or spoofed in some flows) `[added]`.
- **Rating hints:** exported component that performs payments or returns tokens → High; exported info-only screen → Low.
- **Fix constraints (for remediation tasks):** keep deep links and legitimate integrations working (MOB-06); test with explicit and implicit intents (runtime: `adb shell am start` → `needs_runtime`).

### MOB-06 — Custom URL schemes, deep links and app links

- **Classification:** K7 Encapsulation · STRIDE I, S, T · CWE-939, CWE-940, CWE-294 · OWASP M3/M8:2024; MASVS-PLATFORM-1 · *flaw* when sensitive data or confirmations travel through interceptable schemes
- **Tier:** P2 — needs flow analysis of link handlers
- **Course:** FunnyMoney T14: "Read exchanged data to get the customer-specific key. By tricking the user into installing an app from the attacker which can intercept the communication (by registering for the same URL-scheme) and brute-forcing the key" → R12 (random strong 128-bit key; messages encrypted and integrity-protected, AES-GCM). T15: "Read response from the authorization app ... (by registering for the same URL-scheme)", usable "as a valid response of the customer as it is not bound to the login/payment confirmation request" → R13 (per-message 128-bit random value, echoed in the response). Notes: developers may assume inter-app communication cannot be intercepted. L09: route parameters (deep links) turn otherwise unexploitable client XSS into one-click attacks.
- **Applies when:** the app registers URL schemes, App Links/Universal Links or handles deep links.
- **Look for:**
  - Android: `<intent-filter>` with `<data android:scheme="myapp"/>` (custom schemes — any app can register them), App Links with `android:autoVerify="true"` and `https` hosts (and `/.well-known/assetlinks.json` if the backend is in the repo).
  - iOS: `CFBundleURLTypes`/`CFBundleURLSchemes`, handlers `application(_:open:options:)`, `scene(_:openURLContexts:)`, Universal Links entitlements `com.apple.developer.associated-domains` `applinks:` and `apple-app-site-association`.
  - Cross-platform handlers: Flutter `app_links`/`uni_links`/`go_router` deep-link config, React Native `Linking.addEventListener('url')`/React Navigation `linking`, Capacitor `App.addListener('appUrlOpen')`, Cordova custom-URL-scheme plugin.
  - What travels: tokens, OTPs/confirmation responses, keys, OAuth authorization codes (custom-scheme redirect without PKCE → code interception `[added]`), payment data.
  - What deep links trigger: transfers, settings changes, logout of other sessions, loading arbitrary URLs into WebViews, `UIApplication.shared.open(url)` with attacker-controlled URLs — without validation, authentication or in-app confirmation.
- **Pass criteria:** no sensitive data or reusable confirmations via custom schemes — or they are encrypted, integrity-protected and bound to the request with a fresh nonce (R12/R13); verified App/Universal Links for sensitive flows; OAuth with PKCE `[added]`; deep-link parameters validated (R7) and state-changing actions confirmed by the authenticated user in the app.
- **Verify before reporting:** who sends and who receives; whether the backend verifies the nonce binding (server-side; RACE-10 covers replay checks on the server); custom schemes are always claimable by other apps.
- **Secure pattern:** App Links/Universal Links with domain verification; request-bound nonces; deep links that only navigate, never act; allow-list of hosts for any URL taken from a link.
- **Insufficient fixes / anti-patterns:** "obscure" scheme names; encrypting the confirmation without binding it to the transaction (still replayable).
- **Rating hints:** interceptable, reusable confirmation → High (breaks the second factor, FunnyMoney security goal 2); deep link opening arbitrary URLs in a privileged WebView → Medium/High.
- **Fix constraints (for remediation tasks):** keep marketing/navigation deep links working; protocol changes require coordinated app + backend releases with versioning.

### MOB-07 — WebView configuration and JavaScript bridges

- **Classification:** K1 Input Validation and Representation / K7 Encapsulation · STRIDE T, I, E · CWE-749, CWE-79, CWE-940, CWE-295 · OWASP M4/M8:2024; MASVS-PLATFORM-2 · *bug* (or *flaw* for hybrid apps exposing powerful bridges by design)
- **Tier:** P1 — JS bridge plus remote content ≈ code execution
- **Course:** XSS executes script in the app context and steals tokens (L04 P2, L09: client code must neutralize script in API data); S06-29: content and services loaded into a WebView are untrusted; S06-25: never let users (or code) click through certificate warnings — `onReceivedSslError → proceed()` is the code equivalent. WebView specifics are `[added]`.
- **Applies when:** the app uses WebViews or is a hybrid app (Cordova/Capacitor/Ionic, React Native WebView, Flutter WebView).
- **Look for:**
  - Android `WebView`: `setJavaScriptEnabled(true)` together with `addJavascriptInterface(obj, "Android")` exposing sensitive methods while loading remote or attacker-influenced URLs (`loadUrl(intent.getStringExtra("url"))`); `setAllowFileAccess(true)`, `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowContentAccess(true)`; `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)`; `onReceivedSslError(... handler.proceed())`; `shouldOverrideUrlLoading` allowing any navigation; `WebView.setWebContentsDebuggingEnabled(true)` in release; `evaluateJavascript`/`loadDataWithBaseURL` with untrusted strings.
  - iOS `WKWebView`: `userContentController.add(self, name:)` handlers acting without checking `message.frameInfo.securityOrigin`; `evaluateJavaScript("...\(input)")`; `allowFileAccessFromFileURLs` via `setValue`; `loadFileURL(_:allowingReadAccessTo:)` with a broad directory; navigation delegate accepting any server trust; `UIWebView` (deprecated).
  - React Native `react-native-webview`: `originWhitelist={['*']}`, `onMessage` trusting `event.nativeEvent.data`, `injectedJavaScript` with user data, `allowFileAccess`, `allowUniversalAccessFromFileURLs`, `mixedContentMode="always"`.
  - Flutter: `webview_flutter` `JavaScriptMode.unrestricted` + `addJavaScriptChannel` exposing actions; `flutter_inappwebview` `onReceivedServerTrustAuthRequest` → `PROCEED`.
  - `[added]` OAuth/OIDC login in an embedded WebView (`WebView`/`WKWebView` loading the authorization endpoint, intercepting the redirect in `shouldOverrideUrlLoading`) instead of the system browser (Custom Tabs, `ASWebAuthenticationSession`) — RFC 8252 §8.12, the app can read the credentials (protocol → AUTHN-17); `WebSettings.setSafeBrowsingEnabled(false)` / manifest `EnableSafeBrowsing=false` for remote content.
  - Cordova/Capacitor: `config.xml` `<access origin="*">`, `<allow-navigation href="*">`, Capacitor `server.allowNavigation: ['*']`, `server.cleartext: true`, no CSP in `index.html`, native plugins callable from any loaded origin; tokens in `localStorage` + `innerHTML` (XSS → token theft).
- **Language hints:** see above.
- **Pass criteria:** JavaScript and bridges only for bundled or allow-listed HTTPS origins; bridges expose minimal methods and validate origin and input; file/universal access off; SSL errors never bypassed; mixed content blocked; navigation restricted.
- **Verify before reporting:** what the WebView actually loads (static bundled assets vs remote); on Android API ≥ 17 only `@JavascriptInterface` methods are exposed. XSS in web content served by the backend → XSS module; MOB owns the WebView configuration and bridges.
- **Secure pattern:** `WebViewAssetLoader` for local content; origin checks in bridges; `shouldOverrideUrlLoading` allow-list; Capacitor/Cordova CSP and narrow `allowNavigation`.
- **Insufficient fixes / anti-patterns:** hiding the bridge name; filtering `javascript:` URLs only.
- **Rating hints:** bridge exposing tokens/payments to remote or link-controlled content → High; `onReceivedSslError → proceed()` → High (MITM, T12/T13); file access with bundled content only → Low.
- **Fix constraints (for remediation tasks):** keep embedded flows (payment provider pages, help pages) working via allow-lists; test that navigation to non-allow-listed origins is blocked.

### MOB-08 — Transport security: cleartext, certificate validation and pinning

- **Classification:** K3 Security Features · STRIDE I, T, S · CWE-295, CWE-319, CWE-297 · OWASP M5:2024 Insecure Communication; MASVS-NETWORK-1/2 · *bug*; *flaw* when a high-value app has no pinning despite the requirement
- **Tier:** P1 — trust-all TLS is common and critical
- **Course:** FunnyMoney T12 (MITM with a fake certificate, "assuming the customer accepts the certificate warning"), T13 (modify/inject payments); Notes: STRIDE I on the HTTPS flow reveals fake certificates or a compromised CA — "disallow accepting invalid certificates and add certificate pinning"; R11 "Enforce that the app strictly verifies the authenticity of the banking server without giving the user the option to circumvent this" (control: no option to accept non-trusted certificates **and** certificate pinning). S06-25: ~50% of users click through certificate warnings. L07: JSSE raw sockets don't check the hostname; trust-all managers.
- **Applies when:** the app communicates over the network.
- **Look for:**
  - Android `network_security_config.xml`: `cleartextTrafficPermitted="true"` (base or domain config), `<certificates src="user"/>` in release trust anchors (user-installed CAs → MITM), `<pin-set>` presence, expiration and backup pins; manifest `android:usesCleartextTraffic="true"` or missing `networkSecurityConfig`.
  - Android code: `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, `SSLContext.init(null, trustAll, ...)`, OkHttp `.hostnameVerifier { _, _ -> true }`, `CertificatePinner` presence/hosts.
  - iOS: `NSAppTransportSecurity` → `NSAllowsArbitraryLoads = YES`, `NSAllowsArbitraryLoadsInWebContent`, `NSExceptionDomains` with `NSExceptionAllowsInsecureHTTPLoads` or `NSExceptionMinimumTLSVersion = TLSv1.0`; `urlSession(_:didReceive:completionHandler:)` returning `.useCredential` with `URLCredential(trust:)` without evaluation, ignored `SecTrustEvaluateWithError` result; Alamofire `DisabledTrustEvaluator`; TrustKit `kTSKEnforcePinning: false`.
  - Flutter: `HttpClient()..badCertificateCallback = (cert, host, port) => true`, Dio `onHttpClientCreate`/`createHttpClient` doing the same; `http://` base URLs.
  - React Native: `http://` endpoints, custom `OkHttpClientFactory` trusting all, pinning library config.
  - Xamarin/MAUI: `ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`, `ServicePointManager.ServerCertificateValidationCallback = (...) => true`; Cordova `cordova-plugin-advanced-http` `setServerTrustMode('nocheck')`.
  - UI that lets users "continue anyway" on certificate errors.
- **Language hints:** see above.
- **Pass criteria:** TLS only; system trust store without user CAs in release; full chain and hostname validation; no user or code override; pinning with backup pins and a rotation plan for high-value apps (R11).
- **Verify before reporting:** debug-only overrides (`src/debug/res/xml/...`, `<debug-overrides>`) are fine; missing pinning is a finding only where the app's value and threat agents justify R11 (banking/payment) — otherwise a Low/Info recommendation. Generic TLS validation in non-mobile code → CRYPTO-01/02.
- **Secure pattern:** `<base-config cleartextTrafficPermitted="false">` with `<trust-anchors><certificates src="system"/></trust-anchors>` and `<pin-set expiration="...">` (two pins), OkHttp `CertificatePinner`; iOS ATS defaults + `NSPinnedDomains` (iOS 14+) or TrustKit.
- **Insufficient fixes / anti-patterns:** pinning present but a trust-all manager or `proceed()` elsewhere; leaf-only pin without backup (bricking risk); letting the user decide.
- **Rating hints:** trust-all/hostname bypass in release → High; missing pinning in a banking app → Medium (R11); cleartext for non-sensitive static assets → Low.
- **Fix constraints (for remediation tasks):** pin rotation strategy (backup pins, expiry) to avoid locking users out; keep debug proxying via `<debug-overrides>`; MITM testing is runtime work (`needs_runtime`).

### MOB-09 — Backups, screenshots, clipboard, keyboard cache and notifications

- **Classification:** K3 Security Features · STRIDE I · CWE-200, CWE-312, CWE-359 · OWASP M9:2024; MASVS-STORAGE-2, MASVS-PLATFORM-3 · typically a *bug*
- **Tier:** P2 — leakage channels; needs device-level threat context
- **Course:** FunnyMoney Notes: further information-disclosure threats on SharedPreferences — "getting at the customer's backup on Google Drive or a PC, e.g. via phishing for the Google credentials"; T1/R1/R2 (borrowed phone, screen lock). Platform specifics are `[added]`.
- **Applies when:** the app handles credentials, account data or other sensitive information.
- **Look for:**
  - Backups: Android `android:allowBackup="true"` (or unset — default true) without `android:fullBackupContent`/`android:dataExtractionRules` excluding secrets, tokens and databases; custom `BackupAgent` including secrets; iOS sensitive files not excluded (`URLResourceValues.isExcludedFromBackup = true`), Keychain items without `ThisDeviceOnly`.
  - Screenshots/app switcher: no `WindowManager.LayoutParams.FLAG_SECURE` on screens with account data/OTPs (Android; Flutter via platform channel or plugin); iOS no overlay/blur in `sceneWillResignActive`/`applicationWillResignActive`.
  - Clipboard: `ClipboardManager.setPrimaryClip(ClipData.newPlainText(..., otp|iban|password))` without `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+) or clearing; iOS `UIPasteboard.general.string = secret` (Universal Clipboard syncs to other devices) instead of `setItems(_:options: [.localOnly: true, .expirationDate: ...])`.
  - Keyboard cache: password fields without `inputType="textPassword"`/`isSecureTextEntry`; sensitive fields without `textNoSuggestions`/`autocorrectionType = .no`.
  - `[added]` Autofill for credential providers disabled or broken (MASWE-0019): `android:importantForAutofill="no"`/`autofillHints` missing on login fields, iOS fields without `textContentType = .username/.password/.newPassword/.oneTimeCode` — users fall back to weak, reused passwords. Sensitive values shown unmasked by default (PINs, full card/IBAN numbers; MASWE-0036).
  - Notifications: OTPs/amounts on the lock screen (`setVisibility(VISIBILITY_PUBLIC)`), sensitive push payloads.
- **Language hints:** manifest attributes; `res/xml/backup_rules.xml`; Swift `isExcludedFromBackup`; Kotlin `FLAG_SECURE`, `ClipboardManager`.
- **Pass criteria:** secrets excluded from backups (or only stored encrypted with non-exportable device keys); sensitive screens protected according to the app's risk level; sensitive values not on the clipboard (or marked sensitive/local/expiring); sensitive inputs not cached; no secrets on the lock screen.
- **Verify before reporting:** data in backups already encrypted with Keystore/Keychain keys that don't leave the device → `pass`; the app's risk profile (FLAG_SECURE expected for banking, not for a news reader).
- **Secure pattern:** `dataExtractionRules` excluding `sharedpref`/`database` domains with secrets, `allowBackup="false"` for high-value apps; FLAG_SECURE on sensitive activities; secure text entry; private notifications.
- **Insufficient fixes / anti-patterns:** relying on users not backing up; blurring only some screens showing the same data.
- **Rating hints:** plaintext credentials in backups → Medium/High (needs backup-account compromise, e.g. phishing); screenshots/app switcher → Low.
- **Fix constraints (for remediation tasks):** keep backup/restore of non-sensitive settings; FLAG_SECURE affects screen sharing and some accessibility tools — apply selectively.

### MOB-10 — Release build configuration: debuggable flags, test hooks and hardening

- **Classification:** K* Environment (debug mode in production builds) · STRIDE T, E, I · CWE-489, CWE-215, CWE-912 · OWASP M7:2024 Insufficient Binary Protections, M8:2024; MASVS-RESILIENCE · *bug* (*Critical* if a backdoor exists)
- **Tier:** P1 — debuggable or backdoored release build
- **Course:** FunnyMoney R6: obfuscate both apps "to increase the complexity of reverse engineering" — an additional measure; S06-27: obscurity is acceptable only on top of real security. T3/T7: replacing the app or modifying its files on a stolen phone (a debuggable build makes runtime manipulation trivial `[derived]`). L08/L09: dev settings must not reach production.
- **Applies when:** always for mobile apps.
- **Look for:**
  - Android: `android:debuggable="true"` hard-coded in the manifest, `buildTypes { release { debuggable true } }`, `minifyEnabled false`/`isMinifyEnabled = false` in release (no R8 shrinking/obfuscation, no log stripping), `android:testOnly="true"`, unguarded `WebView.setWebContentsDebuggingEnabled(true)`.
  - iOS: `get-task-allow = true` in release entitlements, `DEBUG`/test flags in the Release configuration, `ENABLE_TESTABILITY = YES` in Release.
  - Cross-platform: Flutter debug/profile builds distributed, `kDebugMode`-guarded backdoors; React Native `__DEV__` checks, dev menu, Flipper/Reactotron in release, Metro bundle URLs; MAUI `AndroidLinkMode=None` with debug symbols.
  - `[added]` Debug artifacts shipped (MASWE-0061): JS source maps (`*.map`, `index.android.bundle.map`) or unminified bundles in RN/Capacitor release assets, R8 `mapping.txt` or dSYMs packaged into the APK/IPA, `sourceMap: true` in production Capacitor/Ionic builds.
  - Test hooks in release: staging/test endpoints (`BASE_URL = "https://staging..."`, endpoint switchers), test accounts or login bypass (`if (username == "test")`), hidden debug menus (shake gestures, long-press version label) that disable pinning or show tokens, feature flags enabling them.
- **Language hints:** `build.gradle(.kts)`, `AndroidManifest.xml`, `*.entitlements`, `project.pbxproj` build settings, `pubspec.yaml` flavors, `app.json`/`metro.config.js`.
- **Pass criteria:** release builds are non-debuggable and contain no test hooks, staging endpoints or debug menus; minification/obfuscation enabled where the requirement exists (high-value apps).
- **Verify before reporting:** which variant is actually shipped (CI/fastlane build commands, `assembleRelease`, `flutter build --release`); missing obfuscation alone is a hardening note (Info/Low), never a vulnerability by itself (S06-27). Server-side debug settings → CFG-01; application backdoor credentials → AUTHN-05.
- **Secure pattern:** `release { isMinifyEnabled = true; isDebuggable = false; proguardFiles(...) }`; debug menus compiled only into debug variants (`src/debug`, `#if DEBUG`); build-time endpoint configuration per flavor.
- **Insufficient fixes / anti-patterns:** hiding debug menus behind gestures; runtime checks of `BuildConfig.DEBUG` combined with a debug flag set in release.
- **Rating hints:** debuggable release → Medium/High (code execution in the app context with physical access/adb); login backdoor → Critical; no obfuscation → Info/Low.
- **Fix constraints (for remediation tasks):** keep the debug variant for developers; add R8 keep rules for reflection/serialization (Gson, Moshi, Retrofit) to avoid runtime crashes; smoke-test the release build.

### MOB-11 — Client-side-only security controls; the backend must not trust the app

- **Classification:** K7 Encapsulation (security decisions on the client) · STRIDE T, E, S · CWE-602, CWE-656, CWE-807 · OWASP M8/M3:2024; MASVS-RESILIENCE (note) · *flaw*
- **Tier:** P2 — critical design flaw; needs backend correlation
- **Course:** S06-27/28: root/jailbreak detection fails ("decompile, remove the check, recompile"); "virtually any security mechanism integrated in software components that are installed on the device of users ... can be defeated". FunnyMoney R9 is only a **warning** not to use rooted phones. L04 P1 s.8: mobile apps using REST APIs — any user-chosen request data can be used for attacks; App s.31: "Don't assume the attacker won't find out how the API works" (reverse-engineering the client, traffic analysis). L09: never trust the client; role stored client-side is for UI only. L03/s18 (K7): security state only on the server. Lab 5.3: a privileged API method callable by normal customers.
- **Applies when:** always for mobile apps (with or without the backend in the repo).
- **Look for:**
  - Authorization or feature gating decided in the app (`if (user.role == "admin") showAdmin()`, `isPremium` flags in preferences, local receipt validation only) while the backend does not re-check.
  - Business limits/prices computed in the app and sent to the backend (transfer limits, daily caps, fees, discounts, totals).
  - Local-only PIN/passcode checks that unlock a long-lived token (`if (pin == storedPin)` with the PIN in preferences) instead of server-side or Keystore-bound verification.
  - Second-factor/confirmation decisions taken locally (MOB-14).
  - Root/jailbreak/emulator/Frida detection (`RootBeer`, jailbreak file checks), SafetyNet/Play Integrity/App Attest verdicts evaluated on the device or not sent to the server; certificate pinning or "secret" API paths/keys treated as proof that "only our app can call the API".
  - Backend (if present): endpoints trusting app-provided `userId`, `role`, `isVerified`, `deviceRooted=false`, prices or limits.
- **Language hints:** grep `isRooted|isJailbroken|RootBeer|SafetyNet|PlayIntegrity|DeviceCheck|AppAttest|isPremium|isAdmin|role ==` in app code; backend DTO fields above.
- **Pass criteria:** every security decision is enforced server-side; client checks are UX or defense in depth only; attestation verdicts (if used) are verified server-side and treated as risk signals.
- **Verify before reporting:** trace to the backend when it is in the repo; otherwise record the assumption and an open question ("Does the API enforce the transfer limit?"). Ownership: hidden-UI authorization on the backend → AUTHZ-04; client-controlled security state → VAL-06; server trusting client business values → DESIGN-14. MOB-11 files the mobile-side design that relies on client enforcement.
- **Secure pattern:** server-side authorization, limits and price calculation; server-side verification of Play Integrity/App Attest tokens as an extra signal; Keystore-bound local authentication (MOB-12).
- **Insufficient fixes / anti-patterns:** root detection, obfuscation, pinning, hidden endpoints or app attestation as the only control.
- **Rating hints:** rate by the missing server-side control (client-only transfer limit → High; client-only premium gating → Medium); root detection as the only protection of local secrets → as MOB-01.
- **Fix constraints (for remediation tasks):** implement the server-side check first, keep the client check for UX; account for old app versions in the field; API tests that bypass the app.

### MOB-12 — Device-loss resistance: local authentication, re-authentication and revocation

- **Classification:** K3 Security Features · STRIDE S, E · CWE-287, CWE-306, CWE-613 · OWASP M3:2024 Insecure Authentication/Authorization; MASVS-AUTH-2/3 · *flaw*
- **Tier:** P2 — device-loss threat; Keystore/biometric knowledge needed
- **Course:** FunnyMoney security goal 3: "lost or stolen devices: an attacker with the device should not be able to abuse this to easily get access to the bank account". T1: spoof the customer with a borrowed/stolen phone (credentials stored, phone unlocked) → R1/R2 warnings, R3 (Keystore + biometric unlock) or R4 (enter credentials each time); debate: password every time (weak or written-down passwords) vs biometrics (stronger passwords, weaker biometrics) — "the trend of the industry is going towards using biometric authentication also in banking apps". T3/T7: replace the app or modify its files on the stolen phone. Payments are confirmed in a separate authorization app (second factor).
- **Applies when:** the app keeps users logged in or authorizes sensitive actions.
- **Look for:**
  - The app opens directly into an authenticated state with long-lived refresh tokens and no local re-authentication, even for high-value actions (payments, new payees, limit changes, password/phone/e-mail changes).
  - Biometrics implemented as a boolean UI gate: `BiometricPrompt.authenticate(promptInfo)` without a `CryptoObject` (`onAuthenticationSucceeded` just flips a flag), iOS `LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` result used as the gate without Keychain access control — `[added]` bypassable with runtime instrumentation on a rooted/jailbroken device.
  - Keystore/Keychain settings: `setUserAuthenticationRequired(false)` for high-value keys, `setInvalidatedByBiometricEnrollment(false)` / `.biometryAny` (a newly enrolled fingerprint of a thief unlocks) `[added]`.
  - Local PIN with unlimited attempts or stored in plaintext.
  - `[added]` No device secure lock required (MASWE-0017): keys or tokens used without checking `KeyguardManager.isDeviceSecure()` / without `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` for high-value apps.
  - `[added]` Fallback to the device credential for sensitive transactions (MASWE-0021): `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`, `setDeviceCredentialAllowed(true)`, iOS `.deviceOwnerAuthentication` (passcode fallback) where biometrics-only or server step-up is required — an acquaintance who knows the screen PIN can confirm.
  - Missing server-side session control: logout only clears local storage, no device list / remote revocation, no step-up authentication on the server for sensitive operations.
  - `[added]` Sensitive data left after logout or session end (MASWE-0024): WebView cookies/`localStorage`/cache, HTTP caches, local databases and files not cleared; Keychain items surviving app reinstall (iOS keeps them) without a first-launch cleanup.
- **Language hints:** Kotlin `BiometricPrompt.CryptoObject`, `KeyGenParameterSpec.Builder.setUserAuthenticationRequired/setUserAuthenticationParameters` · Swift `LAContext`, `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)` · Flutter `local_auth` (boolean only) vs Keystore-backed plugins · RN `react-native-biometrics` (signature-based) vs boolean libraries.
- **Pass criteria:** high-value actions require fresh user authentication that is cryptographically bound (Keystore/Keychain key gated by user authentication, server-verified signature) or re-entered credentials; tokens short-lived and revocable; remote device revocation exists.
- **Verify before reporting:** the app's risk profile and threat agents (banking vs to-do app); server-side token lifetime/revocation → SESS-06/09/13; MFA policy → AUTHN-15.
- **Secure pattern:** Keystore key with `setUserAuthenticationRequired(true)` used to sign a server challenge (or decrypt the token) inside `BiometricPrompt` with `CryptoObject`; iOS Keychain item with `.biometryCurrentSet`/`.userPresence` access control; server-side device registry with revocation.
- **Insufficient fixes / anti-patterns:** boolean biometric checks; local PIN compared against a stored value; relying on the device screen lock alone for payments.
- **Rating hints:** banking/payment app without re-authentication on an unlocked stolen phone → High; low-value app → Low.
- **Fix constraints (for remediation tasks):** UX trade-off (course debate) → product decision R3 vs R4; migrate stored tokens; tests that payments prompt for authentication and that revoked devices lose access.

### MOB-13 — Validation of data from device sources, other apps and the backend

- **Classification:** K1 Input Validation and Representation · STRIDE T, E, D · CWE-20, CWE-79, CWE-89, CWE-502 · OWASP M4:2024 Insufficient Input/Output Validation; MASVS-CODE-4 · *bug* (*flaw* if no validation concept exists)
- **Tier:** P2 — input paths across platform sources
- **Course:** FunnyMoney R7: "All data the apps are receiving must first be validated (length and allowed characters) for correctness before processing it further (payment slip data, data entered by the customer, inter-app communication, data from banking server, SharedPreferences data, optical code,...)"; T4: "sending a specifically crafted payment slip to the customer that triggers a vulnerability" (runtime manipulation); T17: crafted initialization letter. S06-29/30: allow-lists, reject. L09: client code must make sure script received from the API is not executed ("the REST API usually does not sanitize data returned to the client").
- **Applies when:** the app parses or renders data from camera/QR/OCR, NFC, files, other apps, clipboard, push messages, the backend or local storage.
- **Look for:**
  - QR/barcode/OCR pipelines (`ZXing`, ML Kit `BarcodeScanning`, `AVCaptureMetadataOutput`, `mobile_scanner`) filling payment fields, URLs or WebViews without validation `[added: e.g. Swiss QR-bill IBAN format, amount range, reference]`.
  - Files and shares from other apps: `ACTION_SEND`/`ACTION_VIEW` with `content://` URIs copied using the provider's `_display_name` as file name (path traversal) `[added]`; documents opened via `UIDocumentPickerViewController`/`application(_:open:)`.
  - Rendering of backend/other data as markup: `Html.fromHtml`, `NSAttributedString(... .html ...)`, `dangerouslySetInnerHTML`/`innerHTML` in hybrid apps, WebView `loadData`.
  - Deserialization of external data: `Serializable`/`Parcelable` extras from other apps, `NSKeyedUnarchiver.unarchiveObject(with:)` (insecure) vs `unarchivedObject(ofClass:from:)` with `requiresSecureCoding` `[added]`.
  - Local SQL built by concatenation: `rawQuery("... " + input)`, `execSQL` with user data.
  - Data read back from preferences/files assumed trusted although T6/T7 show they can be modified on a rooted/stolen device.
  - Push payloads or clipboard content triggering navigation or actions without validation.
  - `[added]` Untrusted content (notifications, messages, scanned text, web pages, other apps' shares) passed into on-device or remote LLM features whose output drives actions or tools (CWE-1427, now mapped to MASWE-0050; AI module owns prompt-injection details when it applies).
- **Language hints:** see above.
- **Pass criteria:** every external source is validated with allow-lists (length, charset, format, range) and rejected on failure; rendered data is encoded; safe parsers and safe deserialization only.
- **Verify before reporting:** who can supply the input (any app, a physical letter, the server); whether parsed values are shown to the user for confirmation before use.
- **Secure pattern:** typed parsing with strict schemas; show parsed payment data for explicit confirmation `[added]`; parameterized SQLite (`query(..., selectionArgs)`); `requiresSecureCoding`.
- **Insufficient fixes / anti-patterns:** trusting the QR code because "the bank printed it"; repairing input instead of rejecting.
- **Rating hints:** crafted QR/link causing a wrong payee/amount without confirmation → High; client XSS in a hybrid app with token access → High; parsing crash → Low/Medium (D).
- **Fix constraints (for remediation tasks):** keep all legitimate formats (e.g. QR-bill specification versions); unit tests with malformed inputs.

### MOB-14 — App-based second factor, transaction confirmation and device binding

- **Classification:** K3 Security Features · STRIDE S, T, R · CWE-294, CWE-308, CWE-345, CWE-330 · OWASP M3:2024; MASVS-AUTH-1/2 · *flaw*
- **Tier:** P2 — protocol design review for high-value apps
- **Course:** FunnyMoney architecture: Banking App + Authorization App, initialized with an optical code from an initialization letter; the customer taps CONFIRM for logins and payments. T14 → R12: "The customer-specific key must be random and strong, and messages between the authorization app and banking server must be encrypted and integrity-protected using a strong cipher" (control: random 128-bit key, AES-GCM). T15 → R13: "Confirmation messages must only be valid for the current login or payment confirmation process, i.e., they must not be reusable" (128-bit random value per message, echoed in the response). T16: spoofed store distributing a modified authorization app → R5 warnings, R6 obfuscation. T21 → R14: key in the Android Keystore. T18 → R15: re-initialization at any time. T23 → R16: initialization letter by registered mail. T2: "assuming the customer does not carefully verify the payment in the authorization app" → the confirmation screen must show what is confirmed `[derived]`.
- **Applies when:** the app implements a second factor, push approval, OTP generation, transaction signing or device enrolment.
- **Look for:**
  - Enrolment: entropy, single use and expiry of activation codes/QR payloads; out-of-band delivery; binding of the device key to the user; whether the device secret is generated in hardware (Keystore/Secure Enclave, non-exportable) or received in plaintext.
  - Confirmation protocol: server challenge contains a fresh random nonce and the transaction details (amount, payee); the app shows those details; the response is signed/MACed with the device key over nonce + transaction data; the backend verifies single use and binding (if in the repo).
  - OTP/TOTP: secret storage (MOB-01/02), code length, time step; `[added]` server-side attempt limiting and replay rejection.
  - Weak key material: customer keys derived from customer IDs/PINs, short keys, `Random` for nonces (DESIGN-15/CRYPTO-03).
  - Downgrade/fallback paths: confirmation possible via SMS/e-mail/none when the app is unavailable (Fail Securely, DESIGN-03); re-enrolment that requires only the password (attacker can enroll their own device).
  - `[added]` Both factors on the same device without isolation (banking app and authorizer on one phone) — note the residual risk.
- **Language hints:** Kotlin `KeyPairGenerator.getInstance("EC", "AndroidKeyStore")`, `Signature.initSign` inside `BiometricPrompt`; Swift `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`; message formats in DTOs (`nonce`, `challenge`, `transactionId`, `signature`).
- **Pass criteria:** device keys strong, random, non-exportable and hardware-backed where available; each confirmation bound to one transaction via a server nonce and integrity-protected; details shown for user verification; enrolment and re-enrolment protected by a strong identity proof; server enforces all of it.
- **Verify before reporting:** server-side verification code (if in the repo) — replay checks themselves → RACE-10, MFA policy → AUTHN-15; otherwise record assumptions and open questions.
- **Secure pattern:** challenge–response with a per-transaction 128-bit nonce, device-key signature over (nonce || amount || payee), single-use enforcement server-side; activation codes via registered mail/QR with short expiry (R16); re-initialization flow (R15) that revokes the old device.
- **Insufficient fixes / anti-patterns:** encrypting a static "CONFIRM" message (replayable, T15); obfuscating the authorizer as the protection (R6 is additional only); SMS fallback for high-value payments.
- **Rating hints:** replayable or unbound confirmation → High/Critical for payments (breaks the second factor, FunnyMoney security goal 2); weak but non-replayable key → Medium.
- **Fix constraints (for remediation tasks):** protocol changes need coordinated backend + app releases with versioning; migrate already enrolled devices; tests for replayed and mismatched nonces (server) and for the confirmation screen content (app).

### MOB-15 — Platform version floor, target SDK and enforced updates

- **Classification:** K* Environment (outdated platform) / K6 Code Quality (deprecated APIs) · STRIDE T, I, E · CWE-1104, CWE-693, CWE-477 · OWASP M8:2024 Security Misconfiguration; MASVS-CODE-1/2; MASWE-0041, 0042, 0043, 0046 · *bug*; *flaw* if a high-value app has no way to force updates `[added]`
- **Tier:** P2 — fast to read; impact comes indirectly through legacy platform defaults
- **Course:** `[added]` — extends L03/s17 (replace deprecated components) and L04 App s.24-25 (patch quickly) to mobile platform versions.
- **Applies when:** Android or iOS app code is present.
- **Look for:**
  - Android `targetSdk`/`targetSdkVersion` below the current Play requirement (API 36 for new apps and updates since 2026-08-31) in Gradle, Flutter (`android/app/build.gradle`) or Expo (`app.json` `android.targetSdkVersion`). Lower targets keep legacy defaults: implicit export with intent filters (< 31), cleartext allowed (< 28), user CAs trusted (< 24), mutable PendingIntents (< 31), writable dynamically loaded code (< 34).
  - Very low `minSdk` or iOS `IPHONEOS_DEPLOYMENT_TARGET` (Podfile `platform :ios`) for high-value apps — devices without security patches stay supported.
  - Deprecated mobile APIs: `UIWebView`, `SecTrustEvaluate`, `NSKeyedUnarchiver.unarchiveObject(with:)`, `MODE_WORLD_READABLE/WRITEABLE`, `FingerprintManager`, `SafetyNet` Attestation API (shut down → Play Integrity).
  - No update enforcement: no Play In-App Updates `AppUpdateType.IMMEDIATE`, no server-driven minimum version, and the backend accepts any app version on sensitive APIs (no version header check).
- **Language hints:** Gradle `targetSdk = 36`, `minSdk` · Flutter `flutter.targetSdkVersion` · Expo `expo-build-properties` · iOS `project.pbxproj` `IPHONEOS_DEPLOYMENT_TARGET` · Kotlin `AppUpdateManager.startUpdateFlowForResult` · backend middleware rejecting `X-App-Version` below a minimum.
- **Pass criteria:** targetSdk meets the current store requirement; the OS floor matches the app's risk; no deprecated-for-security mobile API on reachable paths; high-value apps have a server-enforceable minimum version.
- **Verify before reporting:** the value actually used in the release variant (flavors, `gradle.properties`, Flutter defaults); whether legacy behaviour is overridden explicitly (`android:exported="false"`, `cleartextTrafficPermitted="false"`) — then only the missing store compliance remains (Low). Generic deprecated APIs outside mobile → CFG-12.
- **Secure pattern:** current `targetSdk` with explicit secure manifest attributes; `minSdk` chosen by risk (e.g. ≥ 28 for banking); backend minimum-version check plus immediate in-app update for security releases.
- **Insufficient fixes / anti-patterns:** raising targetSdk while suppressing the resulting lint warnings; a client-only "please update" dialog the user can dismiss.
- **Rating hints:** targetSdk < 24/28/31 with a sensitive behaviour actually affected (user CAs trusted, cleartext, implicit export) → Medium; store non-compliance only → Low; missing forced update in a banking app → Medium; low-value app → Info.
- **Fix constraints (for remediation tasks):** raising targetSdk changes behaviour (storage, exported components, notifications permission, foreground services) — follow the platform migration guide and test the release build; coordinate the minimum-version rollout with the backend.

### MOB-16 — Dynamic code loading and OTA/live-update integrity

- **Classification:** K* Environment / K3 Security Features · STRIDE T, E · CWE-494, CWE-829 · OWASP M2:2024 Inadequate Supply Chain Security, M8:2024; A08:2025 Software or Data Integrity Failures (A08:2021); MASVS-CODE-4; MASWE-0049, 0048 · *flaw* (update design) or *bug* `[added]`
- **Tier:** P2 — remote code injection, but only present in some apps
- **Course:** `[added]` — FunnyMoney T3/T7/T16 (replaced or modified app code) is the closest case; OTA update mechanisms are new.
- **Applies when:** the app loads code at runtime (DEX, native libraries, JS bundles, scripts) or uses over-the-air/live-update services.
- **Look for:**
  - Android `DexClassLoader`/`PathClassLoader`/`InMemoryDexClassLoader` loading from external storage, downloads or the network; `createPackageContext(…, CONTEXT_INCLUDE_CODE | CONTEXT_IGNORE_SECURITY)`; `System.load` from writable directories.
  - iOS `dlopen`/`Bundle(path:)` of downloaded bundles; `JSContext.evaluateScript` of remote code.
  - `expo-updates` without `codeSigningCertificate`/`codeSigningMetadata` or with an `http://` `updates.url`; CodePush without `CodePushPublicKey`; Capacitor live updates (Appflow, Capgo) or Shorebird patches without signing.
  - Capacitor/Cordova `server.url` pointing to a remote host in release builds (remote content with native bridge access, → MOB-07).
- **Language hints:** Kotlin/Java `DexClassLoader(path, ...)`, `System.load(...)` · Swift `dlopen`, `JSContext` · Expo `app.json` `updates.codeSigningCertificate` · RN CodePush `Info.plist`/`strings.xml` `CodePushPublicKey` · Capacitor `capacitor.config.*` `server.url`, `plugins.LiveUpdates`.
- **Pass criteria:** no code is loaded from writable or remote locations, unless it is served over HTTPS and its signature is verified against a key pinned in the app; release builds load their web content from the bundle.
- **Verify before reporting:** whether the loaded path is app-private and written only from the APK/IPA; whether the OTA service signs updates by default in the configured version; store policies restrict OTA to JS/asset changes, which does not remove the integrity risk.
- **Secure pattern:** code signing for OTA (`expo-updates` code signing, CodePush public key, signed Capacitor live updates); dynamic features via Play Feature Delivery instead of custom loaders; bundled web assets via `WebViewAssetLoader`.
- **Insufficient fixes / anti-patterns:** HTTPS alone (a compromised update server still ships code); a hash fetched from the same server; obfuscating the loader.
- **Rating hints:** unsigned OTA or remote DEX over HTTP → Critical (code execution in every installed app); unsigned over HTTPS → High; code loaded from app-private storage written only by the app → Low.
- **Fix constraints (for remediation tasks):** introduce signing with a transition release that ships the public key first; keep the OTA channel working for installed versions; test with a tampered bundle → rejected.

### MOB-17 — Privacy: permissions, identifiers, tracking SDKs, consent defaults and declarations

- **Classification:** K3 Security Features (privacy) · STRIDE I · CWE-359, CWE-250 · OWASP M6:2024 Inadequate Privacy Controls, M2:2024 (third-party SDKs); MASVS-PRIVACY-1..4; MASWE-0066..0074, 0076..0078; GDPR Art. 25 · *flaw* (data-collection design) or *bug* `[added]`
- **Tier:** P2 — store and GDPR relevance; needs platform knowledge
- **Course:** `[added]` — relates to FunnyMoney assets (account data) and DESIGN/DATA data-minimisation checks; mobile privacy controls are new.
- **Applies when:** Android or iOS app code is present.
- **Look for:**
  - Permissions beyond the features: `ACCESS_FINE_LOCATION`/`ACCESS_BACKGROUND_LOCATION`, `READ_CONTACTS`, `READ_SMS`, `QUERY_ALL_PACKAGES`, `MANAGE_EXTERNAL_STORAGE`, `READ_PHONE_STATE`; unused `NS*UsageDescription` keys; permissions requested at launch instead of in context.
  - Persistent identifiers (`Settings.Secure.ANDROID_ID`, IMEI/serial/MAC, `AdvertisingIdClient`, `ASIdentifierManager.advertisingIdentifier` without App Tracking Transparency) sent to analytics or the backend.
  - SDKs collecting before consent: Firebase Analytics collection enabled by default (`firebase_analytics_collection_enabled` not `false`), Facebook `AutoLogAppEventsEnabled`/`AdvertiserIDCollectionEnabled`, AppsFlyer/Adjust/Segment initialised in `Application.onCreate`/`didFinishLaunching` before consent; crash SDKs receiving PII (→ MOB-04); binary SDKs without a known source or version (inventory, CFG-11).
  - `PrivacyInfo.xcprivacy` missing or contradicting the code (`NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, required-reason APIs such as `UserDefaults`, file timestamps, `systemUptime`); the Play Data safety form is outside the repo (`not_verified`).
  - No in-app account and data deletion or export; deletion that only clears local data.
- **Language hints:** `AndroidManifest.xml` `<uses-permission>` · Kotlin `ActivityResultContracts.RequestPermission` · Swift `ATTrackingManager.requestTrackingAuthorization` · iOS `Info.plist` usage descriptions, `PrivacyInfo.xcprivacy` · Flutter `permission_handler` · RN `react-native-permissions`.
- **Pass criteria:** minimal permissions requested in context; no cross-app identifiers or SDK collection before consent; privacy declarations match the code; an in-app deletion path removes server-side data.
- **Verify before reporting:** which features use each permission (a maps app needs location); merged-manifest permissions added by libraries; consent handling may live in a CMP SDK — trace its initialisation order. Server-side retention and deletion → DATA/DESIGN.
- **Secure pattern:** runtime permission requests at the feature, coarse location where enough, analytics disabled until consent (`setAnalyticsCollectionEnabled(true)` after opt-in), app-scoped identifiers, accurate privacy manifest, in-app account deletion calling the backend.
- **Insufficient fixes / anti-patterns:** a privacy policy text instead of technical defaults; hashing a persistent identifier (still a stable identifier).
- **Rating hints:** location/contacts/SMS sent to third-party SDKs without consent → High (GDPR, store removal); advertising ID before consent → Medium; superfluous permission unused in code → Low; missing privacy manifest entries → Low (store rejection).
- **Fix constraints (for remediation tasks):** keep features that legitimately need permissions; gate SDK initialisation on consent without losing crash reporting for consenting users; update store declarations together with the code.

### MOB-18 — UI-level exposure: overlays, accessibility and third-party keyboards

- **Classification:** K7 Encapsulation · STRIDE S, I, T · CWE-1021, CWE-200 · OWASP M8:2024; MASVS-PLATFORM-3; MASWE-0031, 0036, 0039, 0040 · *bug* `[added]`
- **Tier:** P3 — L2-profile hardening against on-device malware
- **Course:** `[added]` — FunnyMoney's malicious "harmless-looking game" (threat agent) is the model; overlay and accessibility abuse are new.
- **Applies when:** the app has credential, confirmation or payment screens and its risk profile is high (banking, payment, wallet, health).
- **Look for:**
  - Confirmation and credential screens without `filterTouchesWhenObscured="true"`/`setFilterTouchesWhenObscured(true)` or checks of `MotionEvent.FLAG_WINDOW_IS_OBSCURED`/`FLAG_WINDOW_IS_PARTIALLY_OBSCURED`, and without `Window.setHideOverlayWindows(true)` (API 31+, `HIDE_OVERLAY_WINDOWS` permission) — tapjacking (MASWE-0039).
  - Sensitive views not flagged `accessibilityDataSensitive` (API 34+); secrets exposed through `contentDescription`/`accessibilityLabel` (MASWE-0040).
  - High-value iOS apps that do not refuse custom keyboards: no `application(_:shouldAllowExtensionPointIdentifier:)` returning `false` for `.keyboard` (MASWE-0031).
- **Language hints:** Android XML `android:filterTouchesWhenObscured` · Kotlin `window.setHideOverlayWindows(true)`, `View.setAccessibilityDataSensitive(ACCESSIBILITY_DATA_SENSITIVE_YES)` · Swift `UIApplication.ExtensionPointIdentifier.keyboard` · Flutter/RN via platform channels.
- **Pass criteria:** high-value screens reject obscured touches and hide overlays; sensitive views are flagged for accessibility services; custom keyboards are blocked where the risk warrants.
- **Verify before reporting:** the app's risk profile (FunnyMoney agents); minSdk support for the APIs; Compose/Flutter equivalents may be set on the hosting activity.
- **Secure pattern:** activity-level `setHideOverlayWindows(true)` on payment flows, `filterTouchesWhenObscured` on confirm buttons, `accessibilityDataSensitive` on PIN/OTP views, keyboard extension refusal on credential entry.
- **Insufficient fixes / anti-patterns:** detecting overlay apps by package name; warning dialogs only.
- **Rating hints:** confirm-payment button without obscured-touch filtering in a banking app → Medium; missing accessibility flag → Low; low-value app → Info.
- **Fix constraints (for remediation tasks):** keep accessibility usable (flag only sensitive views, not whole screens); test with an overlay app and TalkBack/VoiceOver.

### MOB-19 — Resilience controls proportionate to risk (MAS-R)

- **Classification:** K* Environment (binary protection) · STRIDE T, E · CWE-693 · OWASP M7:2024 Insufficient Binary Protections; MASVS-RESILIENCE-1..4; MASWE-0051..0060, 0062, 0064, 0065 · *flaw* when the threat model requires MAS-R and nothing is present
- **Tier:** P3 — defense in depth for high-value apps only
- **Course:** S06-27/28: root/jailbreak detection and obfuscation only raise the effort, "virtually any security mechanism ... can be defeated"; FunnyMoney R6 (obfuscation as additional measure), R9 (warning only). The MAS-R profile mapping is `[added]`.
- **Applies when:** the app is high-value (banking, payment, wallet/EUDIW, DRM, gaming with real money) or the threat model (DESIGN-11) asks for resilience.
- **Look for:**
  - No Play Integrity / App Attest / DeviceCheck, or tokens never sent to the backend (server-side verification → MOB-11).
  - No obfuscation: `-dontobfuscate`, `-keep class ** { *; }`, Flutter release without `--obfuscate --split-debug-info`, unminified RN bundle (release flags themselves → MOB-10).
  - No repackaging, signature or installer-source checks, or a single patchable boolean (`if (isRooted) return`) as the whole control; logic-bearing assets (JS bundles, ML models, config) unsigned.
  - The threat model requires MAS-R but nothing is present, or resilience is presented as the security control (→ MOB-11).
- **Language hints:** Kotlin `IntegrityManagerFactory.create(...)` · Swift `DCAppAttestService` · `proguard-rules.pro` · Flutter `flutter build --obfuscate` · RN Hermes bytecode · `PackageManager.getInstallSourceInfo`.
- **Pass criteria:** MAS-R controls exist where the threat model calls for them, their verdicts are enforced server-side, and they never act as the sole control.
- **Verify before reporting:** the app's risk profile — missing resilience in an ordinary app is not a finding (S06-27); commercial protectors (DexGuard, iXGuard) may be applied in CI outside the repo → `not_verified`.
- **Secure pattern:** server-verified Play Integrity/App Attest tokens as a risk signal, R8/obfuscation with targeted keep rules, layered checks spread through the code, signed assets.
- **Insufficient fixes / anti-patterns:** root detection or obfuscation as the protection of secrets or business rules (→ MOB-01/MOB-11); client-side evaluation of attestation verdicts.
- **Rating hints:** high-value app with MAS-R required and none present → Low–Medium; ordinary app → Info; resilience used instead of a server-side control → rate as MOB-11.
- **Fix constraints (for remediation tasks):** keep keep-rules for reflection/serialisation; roll out attestation in monitor mode before enforcing; support devices without attestation (fallback risk decision on the server).

## Course lessons & pitfalls (quick reference)
- STRIDE on the mobile DFD reveals the non-obvious threats: T8 (app-private SharedPreferences read via root exploit), T12 (standard HTTPS broken by fake certificates → no override + pinning), T15 (URL-scheme interception → per-message nonce) (FunnyMoney Notes).
- Everything in the app is readable and modifiable: keys in binaries (T5), root/jailbreak detection and obfuscation only raise the effort (S06-27/28).
- Identify all realistic threats per element, not one: SharedPreferences via root exploit, via adb on a stolen phone, via phished cloud backups (FunnyMoney Notes).
- DFD redundancy is intended — the same threat appears via several elements (T23 on the letter or as spoofing the customer; T2 via the store, the app or its files).
- User warnings (R1, R2, R5, R8, R9) are requirements, not technical controls — they never offset a technical finding.
- Alternatives are legitimate requirements (R3 Keystore + biometrics **or** R4 don't store); it is a usability/security trade-off decided by the product owner.
- Never let users accept invalid certificates (~50% click through warnings, S06-25); add pinning for high-value apps (R11).
- Encryption alone does not stop replay — bind each confirmation to its request with a fresh random value (R13).
- The backend must enforce everything; mobile APIs are as attackable as web apps and attackers reverse-engineer the client (L04 P1 s.8, App s.31).
- Organisational controls count: registered mail for initialization letters (R16), re-initialization at any time (R15).
- Rate with the FunnyMoney agents: cyber criminals investing heavily for high-value apps, plus thieves/acquaintances with physical access.

## Boundaries
- MOB owns mobile-platform specifics (manifests, `Info.plist`/ATS, `network_security_config`, Keystore/Keychain, IPC, WebView, backups, mobile build variants). Generic modules may flag the same root cause: client-side storage → **DATA-09**, secrets in client code → **DATA-14**, embedded keys → **CRYPTO-04**, certificate validation → **CRYPTO-01/02**, logging → **ERR-04/DATA-11**. Keep the platform evidence in the MOB finding; the lead merges duplicates.
- Backend API security (authorization, injection, business logic, server-side token validation, replay checks) → **AUTHZ**, **INJ**, **AUTHN**, **RACE-10**, **DESIGN-14**; MOB-11/14 check that client-side controls have server-side counterparts and record assumptions when the backend is not in the repo.
- Crypto primitives inside the app (modes, IVs, key sizes, randomness API) → **CRYPTO**; MOB covers where keys live and how platform secure storage is used.
- XSS in web content rendered by hybrid apps → **XSS**; MOB-07 covers WebView configuration and bridges.
- Vulnerable or unpinned mobile dependencies (Gradle, CocoaPods, SwiftPM, pub, npm) → **CFG-10/CFG-11**; server-side debug settings → **CFG-01**; backdoor credentials → **AUTHN-05**.
- `[added]` BaaS rules behind public client keys → **CFG-15**; desktop/server updaters → **CFG-17** (MOB-16 covers mobile OTA and dynamic code loading); mobile CI signing, provenance and non-reproducible builds (MASWE-0075) → **INFRA-17**; model-provider API keys in the app and LLM prompt injection → **AI** module when it applies; privacy data minimisation on the server → **DATA**/**DESIGN** (MOB-17 owns the app side).
