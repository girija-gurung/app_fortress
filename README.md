# App Fortress

Production-grade multi-layer security for Flutter applications.

[![pub package](https://img.shields.io/pub/v/app_fortress.svg)](https://pub.dev/packages/app_fortress)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

| Feature | Description | Android | iOS |
|---------|-------------|---------|-----|
| **Attestation** | Play Integrity API / App Attest | ✅ | ✅ |
| **Root/Jailbreak Detection** | Multi-layer detection (Magisk, KernelSU, Cydia, etc.) | ✅ | ✅ |
| **Emulator Detection** | Simulator/Emulator detection with scoring | ✅ | ✅ |
| **Debugger Detection** | Anti-debugging (JDWP, ptrace, LLDB) | ✅ | ✅ |
| **Hooking Detection** | Frida, Xposed, LSPosed, Substrate | ✅ | ✅ |
| **Proxy Detection** | HTTP proxy & MITM tool detection | ✅ | ✅ |
| **VPN Detection** | VPN connection detection | ✅ | ✅ |
| **Screen Protection** | Keeps the app out of screenshots and recordings | ✅ | ✅ (best effort) |
| **Overlay Protection** | Blocks overlay attacks and screen-reading malware | ✅ | - |
| **Accessibility Abuse Detection** | Untrusted accessibility services | ✅ | - |
| **Signature Verification** | App tampering detection | ✅ | Use App Attest |
| **PIN Module** | Native PIN entry, encryption and display; the PIN never reaches Dart | ✅ | - |
| **Native Security** | C/C++ security layer | ✅ | - |

## Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Platform Setup](#platform-setup)
- [API Reference](#api-reference)
- [Security Features](#security-features)
- [Examples](#examples)
- [PIN Module](#pin-module)

---

## Installation

Add to your `pubspec.yaml`:

```yaml
dependencies:
  app_fortress: ^2.0.0
```

Then run:
```bash
flutter pub get
```

---

## Quick Start

### Basic Setup

```dart
import 'package:flutter/material.dart';
import 'package:flutter/foundation.dart';
import 'package:app_fortress/app_fortress.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Configure App Fortress
  await AppFortress.configure(
    cloudProjectNumber: 123456789, // Your Google Cloud Project Number
    config: kDebugMode
        ? SecurityConfig.development()  // Permissive for testing
        : SecurityConfig.production(    // Strict for release
            expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
          ),
  );

  runApp(const MyApp());
}
```

### Using SecurityGate Widget

The easiest way to protect your app:

```dart
class MyApp extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: SecurityGate(
        // Called when security check fails (blocking threats detected)
        onSecurityCheckFailed: (status) {
          print('Threats: ${status.threats}');
        },
        // Called when security check passes
        onSecurityCheckPassed: (status) {
          print('Security OK');
        },
        // Custom loading widget (optional)
        loadingWidget: const CircularProgressIndicator(),
        // Your app content
        child: const HomePage(),
      ),
    );
  }
}
```

### Manual Security Check

For more control over security handling:

```dart
Future<void> checkSecurity() async {
  final status = await AppFortress.runSecurityCheck();

  if (status.isSecure) {
    // All clear - proceed with app
    navigateToHome();
  } else {
    // Handle threats
    for (final threat in status.threats) {
      print('${threat.code}: ${threat.message} (blocking: ${threat.isBlocking})');
    }

    if (status.shouldBlock) {
      showBlockedScreen();
    }
  }
}
```

---

## Configuration

### SecurityConfig

`SecurityConfig` controls which security checks block the app vs. just warn.

#### Development Configuration (Permissive)

For development and testing - all checks pass, nothing blocks:

```dart
await AppFortress.configure(
  config: SecurityConfig.development(),
);
```

This is equivalent to:
```dart
SecurityConfig(
  allowRootedDevices: true,    // Don't block rooted devices
  allowEmulators: true,        // Don't block emulators
  allowDebugMode: true,        // Don't block debug builds
  blockOnHooking: false,       // Don't block Frida/Xposed
  blockOnDebugger: false,      // Don't block debugger
  blockOnProxy: false,         // Don't block proxy
  blockOnVpn: false,           // Don't block VPN
  blockOnDeveloperOptions: false, // Don't block developer options
  blockOnAdb: false,           // Don't block USB debugging
)
```

#### Production Configuration (Strict)

For release builds - maximum security:

```dart
await AppFortress.configure(
  config: SecurityConfig.production(
    expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
    blockOnProxy: true,   // Block MITM attacks
    blockOnVpn: false,    // Allow VPN (optional)
    blockOnDeveloperOptions: false, // Optional
    blockOnAdb: false,    // Optional (set true for high-security)
  ),
);
```

#### Policy Presets (Recommended)

Use opinionated presets to reduce misconfiguration risk:

```dart
// Banking / fintech: strictest defaults
final banking = SecurityConfig.banking(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
);

// Consumer app: balanced security vs. user friction
final consumer = SecurityConfig.consumer(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
);

// Enterprise / managed fleets: strict, VPN-aware posture
final enterprise = SecurityConfig.enterprise(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
);
```

Preset summary:
- `banking`: blocks root/emulator/debugger/hooking/proxy/debug build/ADB/untrusted accessibility services
- `consumer`: blocks root/debugger/hooking/debug build, detects others
- `enterprise`: blocks root/emulator/debugger/hooking/proxy/VPN/debug build/ADB/untrusted accessibility services

This is equivalent to:
```dart
SecurityConfig(
  expectedSignatures: ['...'],
  allowRootedDevices: false,   // Block rooted devices
  allowEmulators: false,       // Block emulators
  allowDebugMode: false,       // Block debug builds
  blockOnHooking: true,        // Block Frida/Xposed
  blockOnDebugger: true,       // Block debugger
  blockOnProxy: true,          // Block proxy/MITM
  blockOnVpn: false,           // Allow VPN
  blockOnDeveloperOptions: false, // Optional: block developer options
  blockOnAdb: false,           // Optional: block USB debugging
)
```

#### Custom Configuration

Mix and match settings:

```dart
await AppFortress.configure(
  config: SecurityConfig(
    expectedSignatures: ['YOUR_SHA256'],
    allowRootedDevices: false,
    allowEmulators: true,      // Allow emulators for QA
    allowDebugMode: false,
    blockOnHooking: true,
    blockOnDebugger: true,
    blockOnProxy: true,
    blockOnVpn: false,
    blockOnDeveloperOptions: false,
    blockOnAdb: true,          // Example: block ADB in production
  ),
);
```

### SSL Pinning Bootstrap Helper

For paynow-style initialization, you can build pin config with asset certificates
in one call:

```dart
final pinConfig = await CertificatePinConfig.fromAssetCertificates(
  pins: {
    'api.example.com': [
      'BASE64_SPKI_PIN_1',
      'BASE64_SPKI_PIN_2', // key rotation
    ],
  },
  certificateAssetPaths: {
    // Optional legacy fallback (full cert bytes)
    'api.example.com': 'assets/certificates/fullchain.pem',
  },
  allowOnFailure: false, // true only for local development
);

final pinned = PinnedHttpClient(config: pinConfig);
```

Or install globally for all `dart:io` HTTP clients:

```dart
HttpOverrides.global = PinnedHttpOverrides(
  config: pinConfig,
  // Optional: called once per host when a pin mismatch blocks it.
  onPinMismatch: (host, serverPin, issuer) {
    // Report it, for example to Crashlytics.
  },
);
```

How pinning behaves:
- Pins are checked after the TLS handshake and before any request is sent, on
  top of normal validation. The certificate must also be trusted, unexpired and
  issued for the right hostname.
- For a private CA or self-signed certificate, pass a `SecurityContext` that
  trusts it: `PinnedHttpClient(config: pinConfig, context: context)`.
- Pins are compared with the server's own (leaf) certificate. Pinning an
  intermediate or root CA rejects every connection.
- Hosts you don't list get normal TLS validation. Set `blockUnpinnedHosts: true`
  to reject them instead. Hostnames are exact; wildcards are not supported.
- Plain `http://` to a pinned host is rejected, including through a redirect.
  With `blockUnpinnedHosts: true` or `blockPlainHttp: true` it is rejected for
  every host; `blockPlainHttp` still allows HTTPS to hosts you don't list.
- `HttpOverrides.global` applies only to the isolate that sets it. Set it again
  in every background isolate, or use `PinnedHttpClient` there.
- Connections are direct. If your app sets its own proxy on the client,
  connections to pinned hosts are refused.
- `allowOnFailure` is ignored in release builds and never accepts a certificate
  that fails normal validation.
- Only traffic from `dart:io` clients is covered, not WebViews or native SDKs.
- Always include a backup pin, or a key change will lock out installed apps.

### Configuration Options Reference

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `expectedSignatures` | `List<String>` | `[]` | SHA-256 fingerprints of valid app signatures. On Android, any other signature blocks. Not used on iOS |
| `allowRootedDevices` | `bool` | `false` | If `true`, rooted/jailbroken devices won't block |
| `allowEmulators` | `bool` | `false` | If `true`, emulators/simulators won't block |
| `allowDebugMode` | `bool` | `false` | If `true`, debug builds won't block |
| `blockOnHooking` | `bool` | `true` | If `true`, Frida/Xposed detection blocks |
| `blockOnDebugger` | `bool` | `true` | If `true`, debugger attachment blocks |
| `blockOnProxy` | `bool` | `true` | If `true`, HTTP proxy detection blocks |
| `blockOnVpn` | `bool` | `false` | If `true`, VPN connection blocks |
| `blockOnDeveloperOptions` | `bool` | `false` | If `true`, Android Developer Options enabled blocks |
| `blockOnAdb` | `bool` | `false` | If `true`, Android USB debugging (ADB) enabled blocks |
| `blockOnUntrustedAccessibilityService` | `bool` | `false` | If `true`, an untrusted Android accessibility service blocks |

Available presets:
- `SecurityConfig.development()`
- `SecurityConfig.production(...)`
- `SecurityConfig.banking(...)`
- `SecurityConfig.consumer(...)`
- `SecurityConfig.enterprise(...)`

---

## Platform Setup

### Android Setup

#### 1. AndroidManifest.xml (Auto-included)

The plugin automatically adds required permissions. No manual changes needed.

#### 2. Play Integrity API Setup

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Create or select your project
3. Enable **Play Integrity API**
4. Get your **Cloud Project Number** (NOT Project ID)
5. Link your app in [Google Play Console](https://play.google.com/console)

```dart
await AppFortress.configure(
  cloudProjectNumber: 123456789, // Your Cloud Project Number
);
```

#### 3. Get Your App Signature

**If you publish on Google Play**, copy the SHA-256 of the **app signing key** from
Play Console > App signing. Don't use your upload key: Google signs the app again,
so installs from Google Play would be blocked. If the page lists previous app
signing keys, add those too.

For release builds that you sign and distribute yourself:
```bash
keytool -list -v -keystore your-release.keystore | grep SHA256
```

For debug builds:
```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android | grep SHA256
```

Remove colons from the output and use in config:
```dart
SecurityConfig.production(
  expectedSignatures: ['A1B2C3D4E5F6...'], // SHA-256 without colons
)
```

`runSecurityCheck()`, `quickSecurityCheck()` and `SecurityGate` then report
`SIGNATURE_MISMATCH` and block an app signed with any other certificate.

#### 4. ProGuard Rules

Add to `android/app/proguard-rules.pro`:
```proguard
# App Fortress
-keep class com.app.fortress.** { *; }
-keep class com.google.android.play.core.integrity.** { *; }
```

### iOS Setup

#### 1. Info.plist Configuration

Add to `ios/Runner/Info.plist` for proxy and jailbreak app detection:

```xml
<key>LSApplicationQueriesSchemes</key>
<array>
    <!-- Jailbreak detection -->
    <string>cydia</string>
    <string>sileo</string>
    <string>zbra</string>
    <string>filza</string>
    <!-- Proxy/MITM tool detection -->
    <string>charles</string>
    <string>proxyman</string>
    <string>httpcatcher</string>
    <string>surge</string>
    <string>quantumult</string>
    <string>shadowrocket</string>
    <string>potatso</string>
    <string>loon</string>
    <string>stash</string>
    <string>thor</string>
</array>
```

#### 2. App Attest Setup

1. In [Apple Developer Portal](https://developer.apple.com), enable App Attest for your App ID
2. In Xcode: **Signing & Capabilities** → **+ Capability** → **App Attest**

#### 3. Minimum iOS Version

iOS 14.0+ is required for App Attest. Set in `ios/Podfile`:
```ruby
platform :ios, '14.0'
```

With Swift Package Manager, set the Runner target's **Minimum Deployments** to 14.0 in Xcode instead.

---

## API Reference

### Core Methods

#### `AppFortress.configure()`

Initialize the plugin with your settings:

```dart
await AppFortress.configure(
  cloudProjectNumber: 123456789,  // Required for Android attestation
  config: SecurityConfig(...),     // Optional security configuration
);
```

#### `AppFortress.runSecurityCheck()`

Run a comprehensive security check:

```dart
final status = await AppFortress.runSecurityCheck();

print(status.isSecure);    // true if no blocking threats
print(status.shouldBlock); // true if any blocking threat detected
print(status.threats);     // List<SecurityThreat>
```

#### `AppFortress.quickSecurityCheck()`

Run a faster security check (no attestation):

```dart
final status = await AppFortress.quickSecurityCheck();
```

### Individual Checks

```dart
// Root/Jailbreak detection
final isRooted = await AppFortress.isRooted();

// Emulator/Simulator detection
final isEmulator = await AppFortress.isEmulator();

// Debugger detection
final isDebugger = await AppFortress.isDebuggerAttached();

// Hooking framework detection (Frida, Xposed, etc.)
final isHooked = await AppFortress.isHookingDetected();

// HTTP Proxy detection
final isProxy = await AppFortress.isProxyEnabled();

// VPN detection
final isVpn = await AppFortress.isVpnActive();

// Android only: Developer options
final isDevOptions = await AppFortress.isDeveloperOptionsEnabled();

// Android only: USB debugging (ADB)
final isAdbEnabled = await AppFortress.isAdbEnabled();

// Android only: accessibility services that are neither preinstalled nor from a trusted store
final services = await AppFortress.getUntrustedAccessibilityServices();
```

### Screen and Overlay Protection

```dart
// Keep the whole app out of screenshots and recordings
await AppFortress.enableScreenProtection();
await AppFortress.disableScreenProtection();

// Or only one page
ScreenProtectionScope(child: PaymentPage());

// Android only: hide other apps' overlays (12+), drop touches that pass through
// them, and hide content from accessibility services that aren't accessibility
// tools (14+)
await AppFortress.enableOverlayProtection();
await AppFortress.disableOverlayProtection();
```

On iOS, screenshot protection relies on how iOS draws secure text fields, not on a
public API. Test it on each new iOS version you support.

Overlay protection can stop password managers that fill forms through an
accessibility service. Android's autofill keeps working.

### Attestation

```dart
// Request attestation token
final result = await AppFortress.requestAttestation(
  nonce: 'server-generated-nonce',
);

print(result.token);    // Send to your server for verification
print(result.platform); // 'android' or 'ios'
```

To tie the proof to one request, so that it can't be reused for another, hash the
request and use these instead:

```dart
// Android: Play Integrity standard token. The server compares requestDetails.requestHash.
final token = await AppFortress.requestIntegrityToken(requestHash: hash);

// iOS, once per installation: save key.keyId after the server accepts key.attestation
final key = await AppFortress.createAppAttestKey(challenge: 'server-challenge');

// iOS, for each request. INVALID_KEY means: create a new key.
final assertion = await AppFortress.signWithAppAttestKey(
  keyId: keyId,
  clientDataHash: sha256OfRequest, // 32 bytes
);
```

### Device Info

```dart
final info = await AppFortress.getDeviceSecurityInfo();

print(info.platform);           // 'android' or 'ios'
print(info.model);              // Device model
print(info.osVersion);          // OS version
print(info.appVersion);         // App version
print(info.isRooted);           // Root/jailbreak status
print(info.isEmulator);         // Emulator status
print(info.isDebuggerAttached); // Debugger status
print(info.isHookingDetected);  // Hooking status
print(info.isProxyEnabled);     // Proxy status
print(info.isVpnActive);        // VPN status
print(info.isDeveloperOptionsEnabled); // Android developer options status
print(info.isAdbEnabled);       // Android ADB status
print(info.isUntrustedAccessibilityServiceEnabled); // Android accessibility abuse
print(info.signatureSha256);    // App signature (Android)
print(info.installSource);      // Install source
```

### Signature Verification

```dart
final isValid = await AppFortress.verifySignature(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
);
```

On iOS, passing `expectedSignatures` throws `UNSUPPORTED` by design. Use
App Attest + server-side verification for signature/integrity policy decisions.

---

## Security Features

### Root/Jailbreak Detection

Detects rooted Android devices and jailbroken iOS devices through multiple layers:

**Android:**
- su binary locations
- Magisk, KernelSU detection
- Root management apps
- System partition checks
- Developer system builds (`userdebug`/`eng`), including emulators without the Play Store and some custom ROMs
- Native checks

**iOS:**
- Cydia, Sileo, Zebra apps
- Jailbreak file paths
- Symbolic link checks
- Fork ability test
- Dynamic library inspection

### Emulator Detection

**Android:** Uses scoring-based detection to minimize false positives:
- Build properties (HARDWARE, PRODUCT, MODEL)
- QEMU detection
- Hardware files
- Native checks

**iOS:** Compile-time simulator detection.

### Debugger Detection

**Android:**
- `Debug.isDebuggerConnected()`
- JDWP thread detection
- TracerPid check
- Native ptrace detection

**iOS:**
- sysctl P_TRACED flag
- Exception ports check

### Hooking Detection

Detects runtime manipulation frameworks:

**Android:**
- Frida (ports 27042/27043, /proc/maps, and its code and threads if it was renamed)
- Xposed Framework
- LSPosed
- Magisk Hide
- Substrate

**iOS:**
- Frida port check, and its code and threads if it was renamed
- Suspicious dylibs (frida, cycript, ssl_kill)
- Substrate detection

### String Encryption

`EncryptedString` hides strings from someone searching the app binary:

```dart
// Run once, and keep only the result in your code
final encrypted = EncryptedString.encrypt('my-text', 'my-key');

// At runtime. Throws FormatException if the text was altered or the key is wrong.
final text = EncryptedString.decode(encrypted, 'my-key');
```

The key ships in your app, so a determined attacker can still find it. Keep real secrets on your server.

### Proxy Detection

Detects HTTP proxies that could intercept traffic:

**Android:**
- System proxy settings
- WiFi proxy configuration
- Known proxy apps (Charles, Burp, etc.)
- MITM tools

**iOS:**
- CFNetwork proxy settings
- Known proxy apps via URL schemes (Charles, Proxyman, etc.)

### VPN Detection

**Android:**
- NetworkCapabilities TRANSPORT_VPN
- Network interface names (tun, tap, ppp)
- Route table analysis

**iOS:**
- Scoped network settings, which list a tunnel (utun, ppp, ipsec) while a VPN routes traffic through it
- `ipsec` interfaces with a routable address
- Not reported: iOS's own `utun` tunnels, and carrier `ipsec` tunnels that carry the cellular address (Wi-Fi calling, VoLTE)

---

## Examples

### Complete Example

```dart
import 'package:flutter/material.dart';
import 'package:flutter/foundation.dart';
import 'package:app_fortress/app_fortress.dart';

class AppSecurityConfig {
  static const int cloudProjectNumber = 123456789;
  static const List<String> expectedSignatures = [
    'A1B2C3D4E5F6...',
  ];
}

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  await AppFortress.configure(
    cloudProjectNumber: AppSecurityConfig.cloudProjectNumber,
    config: kDebugMode
        ? SecurityConfig.development()
        : SecurityConfig.production(
            expectedSignatures: AppSecurityConfig.expectedSignatures,
            blockOnProxy: true,
            blockOnVpn: false,
          ),
  );

  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: SecurityGate(
        onSecurityCheckFailed: (status) {
          debugPrint('Security threats: ${status.threats}');
        },
        onSecurityCheckPassed: (status) {
          debugPrint('Security check passed');
        },
        child: const HomePage(),
      ),
    );
  }
}
```

### Custom Security Screen

```dart
SecurityGate(
  blockedWidget: (status) => Scaffold(
    body: Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          const Icon(Icons.security, size: 64, color: Colors.red),
          const Text('Security Alert'),
          ...status.threats.map((t) => Text(t.message)),
        ],
      ),
    ),
  ),
  child: const HomePage(),
)
```

### Server-Side Attestation Flow

```dart
Future<void> secureApiCall() async {
  // 1. Get nonce from your server
  final nonce = await api.getNonce();

  // 2. Request attestation
  final attestation = await AppFortress.requestAttestation(nonce: nonce);

  // 3. Send token to your server for verification
  final response = await api.verifyAndGetData(
    attestationToken: attestation.token,
  );

  // 4. Use verified data
  processData(response);
}
```

---

## PIN Module

Native PIN entry and encryption for apps that send PINs to a server whose HSM opens them. The PIN never reaches Dart.

| Part | What it does |
|---|---|
| Keypad and digits field | Native platform views (`FortressPinViews.keypad`, `FortressPinViews.digits`). Each key press goes into a native buffer. |
| PIN capture | One native buffer per field (`createCapture`, `addField`). Wiped after encryption, when the app goes to the background, and on dispose. |
| Encryption | `encryptSet`, `encryptReset`, `encryptChange`: ISO 9564 Format 1 PIN block, encrypted under a one-time 3DES transport key, which is wrapped with the server's RSA public key (RSA-OAEP-SHA256, MGF1 SHA-256). |
| PIN View | `FortressPinViews.reveal` with `prepareReveal`, `showPin` and `clearReveal`: the view keeps its own one-time key, decrypts the PIN block from the server and shows it. |
| Screen protection | `FLAG_SECURE` while a PIN view is shown, shared with any flag the app set. |

What Dart receives: field names, digit counts, yes/no answers, the wrapped key, the encrypted PIN blocks and error codes. Never a digit, a clear PIN, a clear PIN block or a clear key.

```dart
final id = FortressPin.newId('pin');
FortressPin.listen(id, myListener);              // counts, focus, done, wiped
await FortressPin.createCapture(id, 4, false);
await FortressPin.addField(id, 'new');
await FortressPin.addField(id, 'confirm');
// show AndroidView(viewType: FortressPinViews.keypad, ...) and the digits views
final enc = await FortressPin.encryptNewPin('encryptSet', id, 'new', 'confirm', rsaPublicKeyBase64);
// enc['wrappedTransportKeyBase64'], enc['pinBlockBase64'] -> send to your server
FortressPin.unlisten(id);
await FortressPin.disposeCapture(id);
```

Notes:
* Android only for now (tested on Android 7.0, API 24, and later). On iOS every call answers `PIN_NOT_SUPPORTED`.
* Do not call `disableScreenProtection()` while a PIN view is shown: it would remove `FLAG_SECURE` from the window.
* Keys are never stored in the package: the RSA public key comes from your server per session, and the transport key is created per operation.

## Threat Codes

| Code | Severity | Description |
|------|----------|-------------|
| `ROOT_DETECTED` / `JAILBREAK_DETECTED` | High | Device is rooted/jailbroken |
| `EMULATOR_DETECTED` / `SIMULATOR_DETECTED` | Medium | Running on emulator |
| `DEBUGGER_DETECTED` | Critical | Debugger is attached |
| `HOOKING_DETECTED` | Critical | Frida/Xposed detected |
| `PROXY_DETECTED` | High | HTTP proxy configured |
| `VPN_DETECTED` | Medium | VPN is active |
| `DEVELOPER_OPTIONS_ENABLED` | Medium | Android Developer Options enabled |
| `ADB_ENABLED` | High | Android USB debugging enabled |
| `UNTRUSTED_ACCESSIBILITY_SERVICE` | High | Android accessibility service from an untrusted source |
| `DEBUG_BUILD` | Low | App is debug build |
| `UNTRUSTED_INSTALL_SOURCE` | Low | Android app not installed from a trusted store; never blocks |
| `SIGNATURE_MISMATCH` | Critical | Android app signed with a certificate not in `expectedSignatures` |

---

## License

MIT License - see [LICENSE](LICENSE)

## Contributing

Contributions welcome! Please read our contributing guidelines.

## Support

- [Report bugs](https://github.com/girija-gurung/app_fortress/issues)
- [Request features](https://github.com/girija-gurung/app_fortress/issues)
- [Documentation](https://github.com/girija-gurung/app_fortress#readme)
