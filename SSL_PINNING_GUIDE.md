# SSL Certificate Pinning - Implementation Guide

## Overview

App Fortress now implements **production-grade SSL certificate pinning** using:
- ✅ **SPKI (Subject Public Key Info) pinning** per RFC 7469
- ✅ **SHA-256 cryptographic hashing**
- ✅ **Proper DER certificate parsing**
- ✅ **Security logging and error reporting**

## Security Improvements (v1.0.2)

### What Was Fixed?

**CRITICAL VULNERABILITIES FIXED:**
1. ❌ **OLD:** Only pinned first 32 bytes of certificate (insecure!)
2. ✅ **NEW:** Properly extracts and pins Subject Public Key Info (SPKI)
3. ❌ **OLD:** No SHA-256 hashing
4. ✅ **NEW:** Cryptographic SHA-256 hash of public key
5. ❌ **OLD:** Silent failures
6. ✅ **NEW:** Comprehensive security logging

### Why SPKI Pinning?

Pinning the **public key** (not the certificate) allows certificate rotation while maintaining security. As long as the private key remains the same, renewed certificates will pass validation.

---

## Quick Start

### 1. Generate Certificate Pins

#### Option A: Using OpenSSL (Recommended)

```bash
# From a live server
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform der | \
  openssl dgst -sha256 -binary | \
  openssl enc -base64

# Example output:
# 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
```

#### Option B: Using Dart

```dart
import 'dart:io';
import 'package:app_fortress/src/protection/ssl_pinning.dart';

void main() async {
  // From certificate file
  final pemCert = await File('server-cert.pem').readAsString();
  final pin = CertificatePinGenerator.fromPemCertificate(pemCert);
  print('Certificate Pin: $pin');

  // From public key file
  final pemPubKey = await File('server-pubkey.pem').readAsString();
  final pin2 = CertificatePinGenerator.fromPemPublicKey(pemPubKey);
  print('Public Key Pin: $pin2');
}
```

### 2. Configure SSL Pinning

```dart
import 'package:app_fortress/src/protection/ssl_pinning.dart';
import 'package:http/http.dart' as http;

// Production configuration with multiple pins (recommended for backup)
final config = CertificatePinConfig.production(
  pins: {
    'api.example.com': [
      '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', // Current cert
      'k3lW7aIh5sL4xgH1f0xd+rS5pQ4jK2n3YzB9tR8vE2A=', // Backup cert
    ],
    'cdn.example.com': [
      'xF4kL9sD3gH6pQ2nR5zJ8wE1tY7vC3mB4nK0sL2xF9=',
    ],
  },
);

// Create pinned HTTP client
final pinnedClient = PinnedHttpClient(config: config);

// Use the client for HTTP requests
try {
  final response = await pinnedClient.client.get(
    Uri.parse('https://api.example.com/data'),
  );
  print('Response: ${response.body}');
} finally {
  pinnedClient.close();
}
```

### 3. Development Mode (No Pinning)

```dart
// Use this during development to avoid certificate issues
final devConfig = CertificatePinConfig.development();
final client = PinnedHttpClient(config: devConfig);

// All certificates will be accepted (with warnings logged)
```

---

## Advanced Usage

### Certificate Rotation Strategy

To avoid outages during certificate rotation, pin **multiple certificates**:

```dart
final config = CertificatePinConfig.production(
  pins: {
    'api.example.com': [
      'CURRENT_CERT_PIN_HERE',  // Active certificate
      'BACKUP_CERT_PIN_HERE',   // Pre-generated backup cert
      'EMERGENCY_CERT_PIN_HERE', // Emergency backup
    ],
  },
);
```

**Best Practice:**
1. Generate 2-3 key pairs upfront
2. Pin all public keys
3. Use first key pair for current certificate
4. Rotate to second key when cert expires
5. Generate new third key and add to pins

### Custom Error Handling

```dart
class MyPinnedClient extends PinnedHttpClient {
  MyPinnedClient({required super.config});

  @override
  bool _validateCertificate(X509Certificate cert, String host, int port) {
    final isValid = super._validateCertificate(cert, host, port);

    if (!isValid) {
      // Log to your security monitoring system
      SecurityLogger.logPinningFailure(host, cert);

      // Send alert to ops team
      AlertingService.sendSecurityAlert(
        'SSL Pinning Failure',
        'Host: $host, Port: $port',
      );
    }

    return isValid;
  }
}
```

### Testing SSL Pinning

```dart
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('SSL Pinning Tests', () {
    test('Valid pin should pass', () async {
      final config = CertificatePinConfig.production(
        pins: {
          'www.google.com': [
            // Google's actual public key pin (example)
            'WoiWRyIOVNa9ihaBciRSC7XHjliYS9VwUGOIud4PB18=',
          ],
        },
      );

      final client = PinnedHttpClient(config: config);

      // This should succeed
      expect(
        () async => await client.client.get(Uri.parse('https://www.google.com')),
        returnsNormally,
      );

      client.close();
    });

    test('Invalid pin should fail', () async {
      final config = CertificatePinConfig.production(
        pins: {
          'www.google.com': [
            'INVALID_PIN_HASH_HERE',
          ],
        },
      );

      final client = PinnedHttpClient(config: config);

      // This should throw a HandshakeException
      expect(
        () async => await client.client.get(Uri.parse('https://www.google.com')),
        throwsA(isA<HandshakeException>()),
      );

      client.close();
    });
  });
}
```

---

## Security Best Practices

### ✅ DO

1. **Pin multiple certificates** (current + backup)
2. **Use production mode** in release builds
3. **Monitor pinning failures** - they indicate MITM attacks
4. **Rotate pins securely** - plan rotation before expiry
5. **Test thoroughly** - verify pins in staging first
6. **Document your pins** - keep secure record of pin hashes

### ❌ DON'T

1. **Never use development mode in production**
2. **Never hardcode a single pin** - leaves no backup during rotation
3. **Never ignore pinning failures** - they're security events
4. **Never ship without testing** - broken pins = broken app
5. **Never lose your pin records** - you'll need them for rotation

---

## Troubleshooting

### Issue: "Certificate pin validation FAILED"

**Cause:** The server's public key doesn't match any configured pins.

**Solutions:**
1. Verify you generated the pin correctly using OpenSSL
2. Check if the certificate was rotated without updating pins
3. Ensure you're pinning the public key, not the certificate
4. Verify the hostname matches exactly (no wildcards)

### Issue: "Failed to extract SPKI from certificate"

**Cause:** Certificate has non-standard DER encoding or is corrupted.

**Solutions:**
1. Verify certificate is valid: `openssl x509 -in cert.pem -text`
2. Re-export certificate in standard format
3. Check if certificate is actually self-signed or has unusual structure

### Issue: Development mode still blocking connections

**Cause:** `allowOnFailure: false` set incorrectly.

**Solution:**
```dart
// Ensure development config is used correctly
final config = CertificatePinConfig.development();
assert(config.allowOnFailure == true); // Should be true
```

---

## Migration from Old Implementation

If you were using the previous (insecure) SSL pinning:

### Before (INSECURE ❌)
```dart
// Old implementation only checked first 32 bytes
// This was NOT secure!
```

### After (SECURE ✅)
```dart
import 'package:app_fortress/src/protection/ssl_pinning.dart';

// 1. Regenerate all your pins using OpenSSL
final newPins = await generateNewPins(); // Use methods above

// 2. Update configuration
final config = CertificatePinConfig.production(pins: newPins);

// 3. Test thoroughly in staging
// 4. Deploy to production
```

**⚠️ IMPORTANT:** Old pins are NOT compatible! You MUST regenerate all pins.

---

## Technical Details

### What is SPKI?

**Subject Public Key Info** is the public key field in an X.509 certificate, defined in RFC 5280. It includes:
- The public key algorithm identifier
- The public key value

### Why SHA-256?

SHA-256 provides:
- **Collision resistance** - computationally infeasible to find two inputs with same hash
- **Pre-image resistance** - can't reverse hash to find original key
- **Industry standard** - recommended by NIST, NSA, and security researchers

### DER Parsing

The implementation includes a minimal DER (Distinguished Encoding Rules) parser that:
1. Parses X.509 certificate structure
2. Navigates to `TBSCertificate.subjectPublicKeyInfo`
3. Extracts SPKI bytes
4. Handles both short and long length encoding

---

## Performance

- **Minimal overhead** - SPKI extraction is cached per connection
- **No network latency** - validation happens during TLS handshake
- **Memory efficient** - only stores pin hashes, not full certificates

---

## Compliance

This implementation follows:
- ✅ **RFC 7469** - Public Key Pinning Extension for HTTP
- ✅ **RFC 5280** - X.509 Certificate and CRL Profile
- ✅ **NIST SP 800-52** - Guidelines for TLS Implementations
- ✅ **OWASP Mobile Security** - Certificate Pinning recommendations

---

## Support

For issues or questions:
- GitHub Issues: https://github.com/girija870/app_fortress/issues
- Security vulnerabilities: Please report privately

---

## Changelog

### v1.0.2 - SSL Pinning Security Fix
- ✅ Implemented proper SPKI extraction
- ✅ Added SHA-256 cryptographic hashing
- ✅ Added DER certificate parser
- ✅ Added comprehensive security logging
- ✅ Fixed silent failures
- ⚠️ **BREAKING CHANGE:** Old pins are incompatible, must regenerate

### v1.0.1 - Previous version
- ❌ Insecure implementation (only first 32 bytes)
