# App Fortress 🏰

Production-grade multi-layer app security for Flutter applications.

[![pub package](https://img.shields.io/pub/v/app_fortress.svg)](https://pub.dev/packages/app_fortress)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

| Layer | Protection | Android | iOS |
|-------|------------|---------|-----|
| **Attestation** | Play Integrity / App Attest | ✅ | ✅ |
| **Root/Jailbreak** | Multi-layer detection | ✅ | ✅ |
| **Emulator** | Simulator/Emulator detection | ✅ | ✅ |
| **Anti-Debug** | Debugger attachment detection | ✅ | ✅ |
| **Anti-Hooking** | Frida, Xposed, Substrate | ✅ | ✅ |
| **Signature** | App tampering verification | ✅ | ✅ |
| **SSL Pinning** | Certificate pinning | ✅ | ✅ |
| **Encryption** | String obfuscation | ✅ | ✅ |
| **Native** | C/C++ security layer | ✅ | - |

## Installation

```yaml
dependencies:
  app_fortress: ^1.0.0
```

## Quick Start

```dart
import 'package:app_fortress/app_fortress.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  
  // Configure (Android: set your GCP project number)
  await AppFortress.configure(
    cloudProjectNumber: 123456789,
  );
  
  // Option 1: Use SecurityGate widget
  runApp(
    SecurityGate(
      child: MyApp(),
      onSecurityCheckFailed: (status) {
        print('Threats: ${status.threats}');
      },
    ),
  );
  
  // Option 2: Manual check
  final status = await AppFortress.runSecurityCheck();
  if (status.isSecure) {
    runApp(MyApp());
  } else {
    runApp(BlockedApp(threats: status.threats));
  }
}
```

## Usage

### Security Check

```dart
// Full security check
final status = await AppFortress.runSecurityCheck();
print('Is Secure: ${status.isSecure}');
print('Threats: ${status.threats}');

// Quick check (faster)
final quickStatus = await AppFortress.quickSecurityCheck();

// Individual checks
final isRooted = await AppFortress.isRooted();
final isEmulator = await AppFortress.isEmulator();
final isDebugger = await AppFortress.isDebuggerAttached();
final isHooked = await AppFortress.isHookingDetected();
```

### Attestation

```dart
// Get nonce from your server first
final nonce = await yourServer.getNonce();

// Request attestation
final result = await AppFortress.requestAttestation(nonce: nonce);

// Send token to your server for verification
await yourServer.verifyAttestation(result.token);
```

### Device Info

```dart
final info = await AppFortress.getDeviceSecurityInfo();

print('Platform: ${info.platform}');
print('Model: ${info.model}');
print('Is Rooted: ${info.isRooted}');
print('Signature: ${info.signatureSha256}');
```

### Signature Verification

```dart
// Get your app's SHA-256 signature:
// keytool -list -v -keystore your.keystore | grep SHA256
// Remove colons from the output

final isValid = await AppFortress.verifySignature(
  expectedSignatures: ['YOUR_SHA256_WITHOUT_COLONS'],
);
```

### SSL Pinning

```dart
// Generate pins:
// openssl s_client -connect api.example.com:443 | \
//   openssl x509 -pubkey -noout | \
//   openssl pkey -pubin -outform der | \
//   openssl dgst -sha256 -binary | \
//   openssl enc -base64

final client = PinnedHttpClient(
  config: CertificatePinConfig.production(
    pins: {
      'api.example.com': ['sha256/AAAA...', 'sha256/BBBB...'],
    },
  ),
);

final response = await client.client.get(Uri.parse('https://api.example.com/data'));
```

### String Encryption

```dart
// At build time: generate encrypted string
final encrypted = EncryptedString.encrypt('my-api-key', 'secret');
print(encrypted); // Use this value in your code

// At runtime: decrypt
final apiKey = EncryptedString.decode(encrypted, 'secret');

// Or use ObfuscatedString for lazy decryption
final apiKey = ObfuscatedString(
  'encrypted_value_here',
  () => getDecryptionKey(),
);
print(apiKey.value); // Decrypts on first access
```

## Setup

### Android

1. **Add Play Integrity dependency** (already included in plugin)

2. **Configure Google Cloud Project:**
   - Go to [Google Cloud Console](https://console.cloud.google.com)
   - Enable Play Integrity API
   - Link your app in Play Console

3. **Get your Cloud Project Number:**
   - Find it in Google Cloud Console (NOT the Project ID)
   - Pass it to `AppFortress.configure()`

4. **Get your signing certificate SHA-256:**
   ```bash
   keytool -list -v -keystore your-release.keystore | grep SHA256
   ```

### iOS

1. **Enable App Attest:**
   - In Apple Developer Portal, enable App Attest capability
   - In Xcode: Signing & Capabilities → Add "App Attest"

2. **Minimum iOS version:** 14.0

## ProGuard (Android)

Add to `android/app/proguard-rules.pro`:

```proguard
# App Fortress
-keep class com.app.fortress.** { *; }
-keep class com.google.android.play.core.integrity.** { *; }
```

## Example

See the [example](example/) folder for a complete demo app.

## Security Layers Explained

| Check | What it detects | Severity |
|-------|-----------------|----------|
| Root/Jailbreak | su binary, Magisk, Cydia, etc. | High |
| Emulator | QEMU, Genymotion, Simulator | Medium |
| Debugger | JDWP, ptrace, LLDB | Critical |
| Hooking | Frida, Xposed, Substrate | Critical |
| Signature | App tampering/repackaging | Critical |
| Attestation | Device/app integrity | Critical |

## Threat Severity

| Level | Action |
|-------|--------|
| **Critical** | Block app |
| **High** | Block or warn |
| **Medium** | Warn user |
| **Low** | Log only |

## License

MIT License - see [LICENSE](LICENSE)

## Contributing

Contributions welcome! Please read our contributing guidelines.

## Support

- 🐛 [Report bugs](https://github.com/girija870/app_fortress/issues)
- 💡 [Request features](https://github.com/girija870/app_fortress/issues)
- 📖 [Documentation](https://github.com/girija870/app_fortress#readme)
