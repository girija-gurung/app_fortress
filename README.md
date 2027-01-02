<h1 align="center">App Fortress</h1>

<p align="center">
  <strong>Layered app security for Flutter.</strong><br>
  Prove the app is genuine, detect a compromised device, and protect what's on screen and on the wire.
</p>

<p align="center">
  <a href="https://pub.dev/packages/app_fortress"><img src="https://img.shields.io/pub/v/app_fortress.svg" alt="pub package"></a>
  <a href="https://github.com/girija-gurung/app_fortress/actions/workflows/publish.yml"><img src="https://github.com/girija-gurung/app_fortress/actions/workflows/publish.yml/badge.svg?branch=main" alt="Build status"></a>
  <img src="https://img.shields.io/badge/platform-Android%20%7C%20iOS-blue.svg" alt="Platforms: Android and iOS">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#security-policies">Policies</a> ·
  <a href="#guides">Guides</a> ·
  <a href="#platform-setup">Platform setup</a> ·
  <a href="#api-reference">API</a> ·
  <a href="#threat-codes">Threat codes</a>
</p>

---

One package covers the app security work that usually takes several plugins and a lot
of platform code:

- **One call, one policy.** Run every check at once, and let a policy decide what
  blocks the app and what only warns.
- **Backed by the platform.** Google Play Integrity and Apple App Attest give your
  server proof that it can verify itself.
- **Native where it counts.** Detection runs in Kotlin, Swift and C, not in Dart.
- **Private.** No account, no analytics and no App Fortress server. Only attestation
  contacts Google or Apple, and only when you ask for it.

## Features

**Verify the app**

| | Android | iOS |
|---|:---:|:---:|
| **Attestation**: signed proof for your server | Play Integrity | App Attest |
| **Request signing**: proof tied to one request, so it can't be reused | ✅ | ✅ |
| **Signature check**: detects an app signed again by someone else | ✅ | Use App Attest |

**Detect threats**

| | Android | iOS |
|---|:---:|:---:|
| **Root and jailbreak**: Magisk, KernelSU, Cydia, Sileo and others | ✅ | ✅ |
| **Hooking**: Frida, even when renamed, and Substrate; Xposed on Android | ✅ | ✅ |
| **Debuggers** | ✅ | ✅ |
| **Emulators and simulators** | ✅ | ✅ |
| **Proxies and interception tools** | ✅ | ✅ |
| **VPN connections** | ✅ | ✅ |
| **Developer options and USB debugging** | ✅ | - |
| **Untrusted accessibility services** | ✅ | - |

**Protect data**

| | Android | iOS |
|---|:---:|:---:|
| **SSL pinning**: public key pins for every `dart:io` connection | ✅ | ✅ |
| **Screen protection**: keeps the app out of screenshots and recordings | ✅ | Best effort |
| **Overlay protection**: hides overlays and drops touches that pass through them | ✅ | - |
| **PIN module**: native PIN entry and encryption; the PIN never reaches Dart | ✅ | - |
| **String encryption**: hides strings from a search of the app binary | ✅ | ✅ |

> **Know the limits.** Checks that run on the device can be bypassed by an attacker who
> controls it. Use them to raise the effort, and make the decisions that matter on your
> server with [attestation](#attestation).

## Quick Start

**1. Install**

```bash
flutter pub add app_fortress
```

Needs Flutter 3.44, Android 7.0 (API 24) and iOS 14 or later. Coming from 1.x? Read
[Upgrading from 1.x](#upgrading-from-1x) first.

**2. Choose a policy**

```dart
import 'package:app_fortress/app_fortress.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  await AppFortress.configure(
    cloudProjectNumber: 123456789, // Android attestation only
    config: kDebugMode
        ? SecurityConfig.development() // reports threats, never blocks
        : SecurityConfig.production(
            expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
          ),
  );

  runApp(const MyApp());
}
```

**3. Guard your app**

```dart
class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
      home: SecurityGate(child: HomePage()),
    );
  }
}
```

`SecurityGate` runs the checks before it shows `HomePage`. A blocking threat shows a
blocked screen. Any other threat of medium severity or higher shows a warning that the
user can dismiss.

Then finish the [platform setup](#platform-setup). For a complete app, see the
[example](https://github.com/girija-gurung/app_fortress/tree/main/example).

## Security Policies

Start with a preset:

| Blocks on | `consumer` | `production` | `banking` | `enterprise` |
|---|:---:|:---:|:---:|:---:|
| Root or jailbreak, debugger, hooking, debug build, wrong signature | ✅ | ✅ | ✅ | ✅ |
| Emulator, proxy | - | ✅ | ✅ | ✅ |
| USB debugging, untrusted accessibility service | - | Optional | ✅ | ✅ |
| VPN | - | Optional | - | ✅ |
| Developer options | - | Optional | - | - |

```dart
final config = SecurityConfig.banking(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
);
```

A threat that doesn't block is still reported. `SecurityConfig.development()` blocks
nothing.

To set each rule yourself, use `SecurityConfig(...)`, or `copyWith` on a preset:

```dart
final config = SecurityConfig.consumer(
  expectedSignatures: ['YOUR_SHA256_SIGNATURE'],
).copyWith(blockOnProxy: true);
```

<details>
<summary><strong>All options</strong></summary>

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

</details>

## Guides

### Handle Threats Yourself

Skip the widget when you want full control:

```dart
Future<void> checkSecurity() async {
  final status = await AppFortress.runSecurityCheck();

  for (final threat in status.threats) {
    debugPrint('${threat.code}: ${threat.message} (blocking: ${threat.isBlocking})');
  }

  if (status.shouldBlock) {
    showBlockedScreen();
  } else {
    navigateToHome();
  }
}
```

Or keep the widget and replace its screens:

```dart
SecurityGate(
  onSecurityCheckFailed: (status) => debugPrint('Blocked: ${status.threats}'),
  blockedBuilder: (context, status) => Scaffold(
    body: Center(
      child: Text(status.highestBlockingThreat?.message ?? 'Security alert'),
    ),
  ),
  child: const HomePage(),
)
```

`loadingWidget` and `warningBuilder` replace the other two.

### Attestation

Attestation is the strongest check in this package, because your server makes the
decision, not the device.

```dart
Future<void> secureApiCall() async {
  // 1. Your server creates a nonce and uses it once
  final nonce = await api.getNonce();

  // 2. Google or Apple vouches for this app and device
  final attestation = await AppFortress.requestAttestation(nonce: nonce);

  // 3. Your server verifies the token and the nonce
  final response = await api.verifyAndGetData(
    attestationToken: attestation.token,
  );
  processData(response);
}
```

Android accepts a nonce of 16 to 500 characters in URL-safe Base64. A failure throws
`AttestationException` with a `code`.

**Protect a single request.** For sign-in, payments and other sensitive calls, hash the
request and tie the proof to it, so that it can't be reused for another:

```dart
// Android: the server compares requestDetails.requestHash
final token = await AppFortress.requestIntegrityToken(requestHash: hash);

// iOS, once per installation: save key.keyId after the server accepts key.attestation
final key = await AppFortress.createAppAttestKey(challenge: 'server-challenge');

// iOS, for each request. INVALID_KEY means: create a new key.
final assertion = await AppFortress.signWithAppAttestKey(
  keyId: keyId,
  clientDataHash: sha256OfRequest, // 32 bytes
);
```

### SSL Pinning

A pin is the SHA-256 of the server's public key. Get it from the live server:

```bash
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform der | \
  openssl dgst -sha256 -binary | \
  openssl enc -base64
```

Pin it for the whole app, or for one client:

```dart
final pinConfig = CertificatePinConfig.production(
  pins: {
    'api.example.com': [
      'BASE64_SPKI_PIN_1',
      'BASE64_SPKI_PIN_2', // backup key, for rotation
    ],
  },
);

// Every dart:io HTTP client in the app
HttpOverrides.global = PinnedHttpOverrides(
  config: pinConfig,
  // Optional: called once per host when a pin mismatch blocks it
  onPinMismatch: (host, serverPin, issuer) {
    // Report it, for example to Crashlytics
  },
);

// Or one package:http client
final client = PinnedHttpClient(config: pinConfig).client;
final response = await client.get(Uri.parse('https://api.example.com/'));
```

> **Always include a backup pin.** Otherwise a key change locks out every installed app.

<details>
<summary><strong>How pinning behaves</strong></summary>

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

</details>

<details>
<summary><strong>Use a certificate from your assets as a fallback</strong></summary>

```dart
final pinConfig = await CertificatePinConfig.fromAssetCertificates(
  pins: {
    'api.example.com': ['BASE64_SPKI_PIN_1', 'BASE64_SPKI_PIN_2'],
  },
  certificateAssetPaths: {
    'api.example.com': 'assets/certificates/fullchain.pem',
  },
);
```

</details>

### Screen and Overlay Protection

```dart
// The whole app
await AppFortress.enableScreenProtection();

// Or only one page
ScreenProtectionScope(child: PaymentPage());

// Android only: overlays and accessibility services that read the screen
await AppFortress.enableOverlayProtection();
```

- **iOS screenshots:** protection relies on how iOS draws secure text fields, not on a
  public API. Test it on each new iOS version you support.
- **Overlays:** they are hidden on Android 12 and later. On every version, touches that
  pass through them are dropped.
- **Accessibility:** on Android 14 and later, content is hidden from services that
  aren't accessibility tools. This can stop password managers that fill forms that way.
  Android's autofill keeps working.

### String Encryption

Hide strings from someone searching the app binary:

```dart
// Run once, and keep only the result in your code
final encrypted = EncryptedString.encrypt('my-text', 'my-key');

// At runtime. Throws FormatException if the text was altered or the key is wrong.
final text = EncryptedString.decode(encrypted, 'my-key');
```

The key ships in your app, so a determined attacker can still find it. Keep real
secrets on your server.

## Platform Setup

### Android

**Permissions and R8 rules** are applied automatically.

**Play Integrity**

1. Enable **Play Integrity API** for your project in the
   [Google Cloud Console](https://console.cloud.google.com).
2. Link that project to your app in the [Play Console](https://play.google.com/console).
3. Pass the project **number**, not its ID, as `cloudProjectNumber`.
4. Add to `android/app/proguard-rules.pro`:

   ```proguard
   -keep class com.google.android.play.core.integrity.** { *; }
   ```

**App signature**

> **On Google Play, use the app signing key, not your upload key.** Google signs the app
> again, so the upload key would block every install from the store.

Copy its SHA-256 from **Play Console > App signing**, and include any previous app
signing keys listed there. For builds that you sign and distribute yourself:

```bash
keytool -list -v -keystore your-release.keystore | grep SHA256
```

`expectedSignatures` takes the value with or without colons.

### iOS

**App Attest:** enable it for your App ID in the
[Apple Developer Portal](https://developer.apple.com), then add it in Xcode under
**Signing & Capabilities > + Capability > App Attest**.

**Minimum version:** set `platform :ios, '14.0'` in `ios/Podfile`. With Swift Package
Manager, set the Runner target's **Minimum Deployments** to 14.0 instead.

**Info.plist:** let the app look for jailbreak and proxy tools.

<details>
<summary><strong>LSApplicationQueriesSchemes</strong></summary>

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

</details>

## API Reference

| Checks | Returns |
|---|---|
| `runSecurityCheck()` | Every threat found, with your policy applied |
| `quickSecurityCheck()` | The same, without `DEBUG_BUILD` and `UNTRUSTED_INSTALL_SOURCE` |
| `getDeviceSecurityInfo()` | Every signal, plus device, app version and install source |
| `isRooted()`, `isEmulator()`, `isDebuggerAttached()`, `isHookingDetected()` | One check |
| `isProxyEnabled()`, `isVpnActive()` | One check |
| `isDeveloperOptionsEnabled()`, `isAdbEnabled()` | One check, Android only |
| `getUntrustedAccessibilityServices()` | Package names, Android only |
| `verifySignature(...)` | Whether the signature matches. Throws `UNSUPPORTED` on iOS |

| Attestation | Platform |
|---|---|
| `requestAttestation(nonce:)` | Android, iOS |
| `prepareIntegrityToken()`, `requestIntegrityToken(requestHash:)` | Android |
| `createAppAttestKey(challenge:)`, `signWithAppAttestKey(...)` | iOS |

| Protection | Platform |
|---|---|
| `enableScreenProtection()`, `disableScreenProtection()` | Android, iOS |
| `enableOverlayProtection()`, `disableOverlayProtection()` | Android |

These are static methods on `AppFortress`. The
[API documentation](https://pub.dev/documentation/app_fortress/latest/) covers every
class.

<details>
<summary><strong>How each check works</strong></summary>

| Check | Android | iOS |
|---|---|---|
| **Root or jailbreak** | `su` binaries, Magisk, KernelSU, root apps, a writable system partition, developer system builds, native checks | Cydia, Sileo, Zebra and Filza, jailbreak files, symbolic links, writing outside the sandbox, injected libraries |
| **Hooking** | Frida's port, libraries, code and threads; Xposed and Substrate libraries | Frida's port, libraries, code and threads; Cycript, SSL Kill Switch and Substrate |
| **Debugger** | `Debug.isDebuggerConnected()`, TracerPid, debuggable builds | `P_TRACED`, exception ports |
| **Emulator** | A score of build properties, QEMU, hardware files and native checks, to limit false positives | Decided at compile time |
| **Proxy** | System and Wi-Fi proxy settings, known proxy and interception apps | CFNetwork settings, known proxy apps |
| **VPN** | `TRANSPORT_VPN`, interface names, routes | Scoped network settings, `ipsec` interfaces. Ignores iOS's own tunnels and carrier tunnels that carry the cellular address (Wi-Fi calling, VoLTE) |

A debug build on Android always reports `DEBUGGER_DETECTED`. Developer system builds
include emulators without the Play Store and some custom ROMs.

</details>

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
* `disableScreenProtection()` does not expose a PIN view: while one is shown, the screen stays protected and the call returns false.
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
| `DEBUG_BUILD` | Low | Android debug build |
| `UNTRUSTED_INSTALL_SOURCE` | Low | Android app not installed from a trusted store; never blocks |
| `SIGNATURE_MISMATCH` | Critical | Android app signed with a certificate not in `expectedSignatures` |

`quickSecurityCheck()` uses `ROOT_DETECTED` and `EMULATOR_DETECTED` on both platforms.
`runSecurityCheck()` uses `JAILBREAK_DETECTED` and `SIMULATOR_DETECTED` on iOS.

## Upgrading from 1.x

Some settings that had no effect in 1.x are now enforced, and can block your app or its
connections. Check these before you release:

1. **SSL pins:** a wrong pin now blocks the connection. Generate pins again if they
   came from `CertificatePinGenerator.fromPemCertificate()`. Pins made with the
   OpenSSL command stay the same. See [SSL Pinning](#ssl-pinning).
2. **`expectedSignatures`:** an Android app signed with any other certificate is now
   blocked. See [App signature](#android).
3. **`banking` and `enterprise` presets:** they now block untrusted accessibility
   services.
4. **`EncryptedString`:** old text still decrypts. Encrypt it again to get the new
   protection.

The [changelog](https://github.com/girija-gurung/app_fortress/blob/main/CHANGELOG.md)
lists every change.

## Contributing

[Issues](https://github.com/girija-gurung/app_fortress/issues) and pull requests are
welcome. Run `dart format .`, `flutter analyze` and `flutter test` before you open one.

## License

Released under the [MIT License](LICENSE).
