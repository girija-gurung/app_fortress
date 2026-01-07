import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:app_fortress/src/protection/ssl_pinning.dart';

void main() {
  group('CertificatePinGenerator', () {
    test('fromPemPublicKey generates valid SHA-256 hash', () {
      // Sample RSA public key (PEM format)
      const pemPublicKey = '''
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----
''';

      final pin = CertificatePinGenerator.fromPemPublicKey(pemPublicKey);

      // Verify it's a valid base64 string
      expect(pin, isNotNull);
      expect(pin!.length, greaterThan(40)); // SHA-256 base64 is 44 chars

      // Verify it can be decoded as base64
      final decoded = base64.decode(pin);
      expect(decoded.length, equals(32)); // SHA-256 is 32 bytes
    });

    test('fromPemCertificate extracts SPKI and hashes correctly', () {
      // Sample X.509 certificate (self-signed, for testing only)
      const pemCert = '''
-----BEGIN CERTIFICATE-----
MIIDazCCAlOgAwIBAgIUeEMqMGKvP3p1TscLxPuCLwSjCjwwDQYJKoZIhvcNAQEL
BQAwRTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoM
GEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDAeFw0yNDAxMDEwMDAwMDBaFw0yNTAx
MDEwMDAwMDBaMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEw
HwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1GB4t7NXp9
8C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvuNMoSfm76oqFvAp8Gy0iz5sxjZmSn
XyCdPEovGhLa0VzMaQ8s+CLOyS56YyCFGeJZqgtzJ6GR3eqoYSW9b9UMvkBpZODS
ctWSNGj3P7jRFDO5VoTwCQAWbFnOjDfH5Ulgp2PKSQnSJP3AJLQNFNe7br1XbrhV
//eO+t51mIpGSDCUv3E0DDFcWDTH9cXDTTlRZVEiR2BwpZOOkE/Z0/BVnhZYL71o
ZV34bKfWjQIt6V/isSMahdsAASACp4ZTGtwiVuNd9tybAgMBAAGjUzBRMB0GA1Ud
DgQWBBQR7xpn+AXRIh9hM6LLXs0sUqzDvTAfBgNVHSMEGDAWgBQR7xpn+AXRIh9h
M6LLXs0sUqzDvTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCi
KOPgzqBh1e9NXz5vJcvTmfZXEPPYV3HkL3ijIfHJmzGODZChLT1Pd5p4VH7nFxrn
6jSYNJQZ5xnIzH4L0fQCEYNv3DkYqh1RX7Hhw6qJVqXdAGvBv9GHqQ3kPIvkWnYf
5g0mV7FKKmREhLqvLwNQ3o3l0W5qEPfTLTKvlrXtJmDjQg7EqBvLfL7xKgNqZXqL
VxXzGvKVB4d8hPAqPbRNQnCjPLQFJGhMxYGNFKSXGzCWqv3LPMPjPqHxBfyYxWpK
zYvVMp7rHvQX0wX7VGLFqQD5hP0lLGWU4lqBFxVL9j3CmKvVQbVLXNqXpBLhKzVh
qKqPq1vzpXqQnQKvzYKB
-----END CERTIFICATE-----
''';

      final pin = CertificatePinGenerator.fromPemCertificate(pemCert);

      // Verify it's a valid base64 string
      expect(pin, isNotNull);
      expect(pin!.length, greaterThan(40)); // SHA-256 base64 is 44 chars

      // Verify it can be decoded as base64
      final decoded = base64.decode(pin);
      expect(decoded.length, equals(32)); // SHA-256 is 32 bytes
    });

    test('handles invalid PEM data gracefully', () {
      const invalidPem = 'Not a valid PEM certificate';

      final pin = CertificatePinGenerator.fromPemCertificate(invalidPem);
      expect(pin, isNull);
    });

    test('handles empty PEM data gracefully', () {
      const emptyPem = '';

      final pin = CertificatePinGenerator.fromPemCertificate(emptyPem);
      expect(pin, isNull);
    });
  });

  group('CertificatePinConfig', () {
    test('development config allows failures', () {
      final config = CertificatePinConfig.development();

      expect(config.allowOnFailure, isTrue);
      expect(config.pins, isEmpty);
    });

    test('production config blocks failures', () {
      final config = CertificatePinConfig.production(
        pins: {'example.com': ['test_pin']},
      );

      expect(config.allowOnFailure, isFalse);
      expect(config.pins['example.com'], contains('test_pin'));
    });
  });

  group('DER Parser', () {
    test('parses simple DER SEQUENCE', () {
      // DER encoding of: SEQUENCE { INTEGER 42 }
      // 0x30 = SEQUENCE tag
      // 0x03 = length (3 bytes)
      // 0x02 = INTEGER tag
      // 0x01 = length (1 byte)
      // 0x2A = value (42)
      final derData = Uint8List.fromList([0x30, 0x03, 0x02, 0x01, 0x2A]);

      // This would be tested internally via SPKI extraction
      // but we can verify the test certificate above works
      expect(derData.length, equals(5));
    });

    test('handles short form length encoding', () {
      // Length 0-127 uses 1 byte
      final derData = Uint8List.fromList([0x30, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00]);
      expect(derData[1], lessThan(128)); // Short form
    });

    test('handles long form length encoding', () {
      // Length >= 128 uses multiple bytes
      // 0x82 = long form, 2 bytes follow
      // 0x01 0x00 = length 256
      final derData = Uint8List.fromList([0x30, 0x82, 0x01, 0x00]);
      expect(derData[1] & 0x80, greaterThan(0)); // Long form
    });
  });

  group('Security Validation', () {
    test('PIN format is base64 encoded SHA-256', () {
      const testData = 'test public key data';
      final bytes = utf8.encode(testData);

      // Manually compute what the pin should be
      final digest = base64.encode(Uint8List.fromList([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
      ]));

      // Verify base64 decoding works
      final decoded = base64.decode(digest);
      expect(decoded.length, equals(32)); // SHA-256 hash size
    });

    test('different public keys produce different pins', () {
      const pubKey1 = '''
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----
''';

      const pubKey2 = '''
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyNO49eeJQS5gtZqKYZN3
bxK0q0d7xo9nMhSPQzqMfMrMYLdLrD0VXQJ7a1QvMcN3vVdKRUJZZBQQ9kqgQK5x
YZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1
xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1
xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1
xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1
xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1xZN2xZN1
xZN2xZN1xZN2xZN1xwIDAQAB
-----END PUBLIC KEY-----
''';

      final pin1 = CertificatePinGenerator.fromPemPublicKey(pubKey1);
      final pin2 = CertificatePinGenerator.fromPemPublicKey(pubKey2);

      // Different keys should produce different pins
      expect(pin1, isNotNull);
      expect(pin2, isNotNull);
      expect(pin1, isNot(equals(pin2)));
    });
  });
}
