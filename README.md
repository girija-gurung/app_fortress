# App Fortress 🏰

Production-grade app security & anti-reverse engineering module for Flutter applications.

## Features

### Runtime Security
- **Play Integrity API** (Android) - Hardware-backed attestation
- **App Attest** (iOS) - Cryptographic device validation
- **Root/Jailbreak Detection** - Multi-layered detection
- **Emulator/Simulator Detection** - Development environment detection
- **Hooking Detection** - Frida, Xposed, Substrate detection
- **Signature Verification** - App tampering detection

### Anti-Reverse Engineering
- **SSL/Certificate Pinning** - Prevent MITM attacks and traffic inspection
- **Anti-Debugging** - Detect debugger attachment (JDWP, ptrace, LLDB)
- **String Encryption** - Protect sensitive strings from static analysis
- **Code Obfuscation** - ProGuard/R8 rules for Android
- **Native Security Layer** - Critical checks in C (harder to decompile)

### Architecture
- **Clean Architecture** - Domain-driven design with proper separation

## Architecture

```
lib/
├── app_security.dart           # Main export
├── src/
│   ├── core/                   # Config, constants, errors, logger
│   ├── domain/                 # Entities, repositories, use cases
│   ├── data/                   # Datasources, repository implementations
│   └── presentation/           # Service, widgets
android/
└── IntegrityPlugin.kt          # Native Android implementation
ios/
└── IntegrityPlugin.swift       # Native iOS implementation
```

## Quick Start

### 1. Configuration

```dart
// Development
final config = SecurityConfig.development(
  apiBaseUrl: 'http://10.0.2.2:8000',
);

// Production
final config = SecurityConfig.production(
  apiBaseUrl: 'https://api.yourapp.com',
  expectedSignatures: ['YOUR_SHA256_FINGERPRINT'],
);
```

### 2. App Startup with SecurityGate

```dart
void main() {
  runApp(
    SecurityGate(
      config: config,
      child: const MyApp(),
    ),
  );
}
```

### 3. Manual Verification

```dart
final security = SecurityService(config: config);

// Full verification with server attestation
final status = await security.verify();

// Quick local check only
final quickStatus = await security.quickCheck();

// Check status
if (status.shouldBlockApp) {
  // Handle blocked state
}

// Get session token for API calls
final token = security.sessionToken;
```

### 4. Sensitive Operations

```dart
try {
  await security.requireSecureEnvironment();
  // Proceed with sensitive operation
} on SecurityCheckFailedException catch (e) {
  // Handle security failure
  print('Threats: ${e.threats}');
}
```

## Setup

### Android

1. Add Play Integrity dependency:

```gradle
// android/app/build.gradle
dependencies {
    implementation 'com.google.android.play:integrity:1.3.0'
}
```

2. Copy `IntegrityPlugin.kt` to your Android module
3. Register in `MainActivity.kt`:

```kotlin
override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
    super.configureFlutterEngine(flutterEngine)
    flutterEngine.plugins.add(IntegrityPlugin())
}
```

4. Update `CLOUD_PROJECT_NUMBER` in `IntegrityPlugin.kt`

### iOS

1. Enable App Attest in Apple Developer Portal
2. Add capability in Xcode
3. Copy `IntegrityPlugin.swift` to your iOS module
4. Register in `AppDelegate.swift`:

```swift
IntegrityPlugin.register(with: registrar(forPlugin: "IntegrityPlugin")!)
```

### Backend

See separate backend documentation for FastAPI server setup.

## Security Checks

| Check | Android | iOS | Severity |
|-------|---------|-----|----------|
| Root/Jailbreak | ✅ | ✅ | High |
| Emulator/Simulator | ✅ | ✅ | Medium |
| Hooking (Frida/Xposed) | ✅ | ✅ | Critical |
| Signature Verification | ✅ | ✅ | Critical |
| Platform Attestation | ✅ | ✅ | Critical |
| Debug Mode | ✅ | ✅ | Low |
| Unofficial Install | ✅ | ✅ | Medium |

## Security Levels

| Level | Description | Action |
|-------|-------------|--------|
| `trusted` | All checks passed | Full access |
| `cautious` | Minor warnings | Log activity |
| `suspicious` | Significant risks | Show warning |
| `compromised` | Critical threats | Block app |
| `unknown` | Unable to verify | Handle gracefully |

## Configuration Options

```dart
SecurityConfig(
  apiBaseUrl: 'https://api.example.com',
  expectedSignatures: ['ABC123...'],
  allowDebugMode: false,           // Block debug builds
  allowEmulator: false,            // Block emulators
  strictRootCheck: true,           // Block rooted devices
  sessionTimeout: Duration(hours: 1),
  attestationCacheDuration: Duration(minutes: 5),
  maxRetryAttempts: 3,
  retryDelay: Duration(seconds: 2),
  requestTimeout: Duration(seconds: 30),
  enableLogging: false,            // Production: disable
);
```

## Error Handling

```dart
final result = await security.verify();

// Using Result type
result.fold(
  onSuccess: (status) {
    // Handle success
  },
  onFailure: (exception) {
    // Handle specific exception types
    switch (exception) {
      case AttestationException():
        // Attestation failed
      case NetworkSecurityException():
        // Network error
      case SecurityTimeoutException():
        // Request timed out
    }
  },
);
```

## Best Practices

1. **Always verify before sensitive operations**
2. **Use production config in release builds**
3. **Keep expected signatures updated**
4. **Monitor for unusual patterns**
5. **Implement graceful degradation**
6. **Test on real devices**

## License

Proprietary - Internal use only

---

## Anti-Reverse Engineering Usage

### 1. SSL Certificate Pinning

```dart
final protection = ProtectionManager(
  config: ProtectionConfig.production(
    sslPins: {
      'api.yourapp.com': [
        'sha256/AAAA...', // Primary pin
        'sha256/BBBB...', // Backup pin
      ],
    },
  ),
);

await protection.initialize();

// Use pinned client for all API calls
final response = await protection.secureGet(
  Uri.parse('https://api.yourapp.com/data'),
  attestationToken: security.sessionToken,
);
```

Generate pins:
```bash
# From live server
openssl s_client -connect api.yourapp.com:443 | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform der | \
  openssl dgst -sha256 -binary | \
  openssl enc -base64
```

### 2. Anti-Debugging Protection

```dart
// Initialize with debug monitoring
final protection = ProtectionManager(
  config: ProtectionConfig.production(
    sslPins: {...},
    enableAntiDebug: true,
    enableContinuousMonitoring: true,
    exitOnDebugger: true, // Crash app if debugger detected
    onDebuggerDetected: () {
      // Log security incident
      analytics.logSecurityEvent('debugger_detected');
    },
  ),
);

// Manual check
final debugResult = await protection.checkDebugger();
if (debugResult.isDebugged) {
  print('Debugger detected via: ${debugResult.detectedMethods}');
}
```

### 3. String Encryption

**Step 1: Generate encrypted strings at build time**
```dart
void main() {
  const key = 'your-build-time-key';
  
  // Run this script to generate encrypted values
  print(StringEncryptor.generate('your-api-key', key));
  print(StringEncryptor.generate('your-secret', key));
}
```

**Step 2: Use in production code**
```dart
// Instead of hardcoded strings:
// const apiKey = 'sk-1234567890'; // ❌ Visible in binary

// Use encrypted strings:
final apiKey = ObfuscatedString(
  'base64_encrypted_value_from_step1',
  () => _getDecryptionKey(),
);

// Access when needed
final decrypted = apiKey.value;

// Clear from memory when done
apiKey.clear();
```

### 4. ProGuard/R8 Obfuscation (Android)

Add to `android/app/build.gradle`:
```gradle
android {
    buildTypes {
        release {
            minifyEnabled true
            shrinkResources true
            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'),
                         'proguard-rules.pro'
        }
    }
}
```

Copy `proguard-rules.pro` from the module to your project.

### 5. Native Security Layer (Android NDK)

**Step 1: Add to build.gradle**
```gradle
android {
    externalNativeBuild {
        cmake {
            path "src/main/cpp/CMakeLists.txt"
        }
    }
}
```

**Step 2: Copy native files**
Copy `android/native/` to `android/app/src/main/cpp/`

**Step 3: Use native checks**
```kotlin
// In Kotlin
val result = NativeSecurity.runSecurityCheck()
if (result["debugger"] == true || result["root"] == true) {
    // Handle threat
}
```

---

## Complete Integration Example

```dart
void main() async {
  // 1. Initialize protection
  final protection = ProtectionManager(
    config: ProtectionConfig.production(
      sslPins: {'api.yourapp.com': ['sha256/...']},
      exitOnDebugger: true,
    ),
  );
  await protection.initialize();
  
  // 2. Initialize security service
  final security = SecurityService(
    config: SecurityConfig.production(
      apiBaseUrl: 'https://api.yourapp.com',
      expectedSignatures: ['YOUR_SHA256'],
    ),
  );
  
  runApp(
    SecurityGate(
      config: security.config,
      child: MyApp(
        protection: protection,
        security: security,
      ),
    ),
  );
}

// In your API client
class ApiClient {
  final ProtectionManager protection;
  final SecurityService security;
  
  Future<Response> secureRequest(String path) async {
    // Re-verify security for sensitive operations
    await security.requireSecureEnvironment();
    
    // Use pinned client with attestation
    return protection.securePost(
      Uri.parse('https://api.yourapp.com$path'),
      attestationToken: security.sessionToken,
    );
  }
}
```

---

## Security Layers Summary

| Layer | Protection | Implementation |
|-------|------------|----------------|
| **Transport** | MITM, Traffic Inspection | SSL Pinning |
| **Runtime** | Debugging, Hooking | Anti-Debug + Frida Detection |
| **Binary** | Static Analysis | ProGuard + Native Code |
| **Data** | String Extraction | Encrypted Strings |
| **Integrity** | Tampering | Attestation + Signature Check |
| **Environment** | Root, Emulator | Multi-layer Detection |
