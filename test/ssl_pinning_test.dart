import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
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
        pins: {
          'example.com': ['test_pin'],
        },
      );

      expect(config.allowOnFailure, isFalse);
      expect(config.pins['example.com'], contains('test_pin'));
    });
  });

  group('pins match OpenSSL', () {
    // Computed with the OpenSSL command on CertificatePinGenerator.
    const expected = {
      'good': 'a4oFETwZOCHQKKDiN+OwVGlDsxN9yI7CW95TunNO+Zo=',
      'other_key': 'UGbb71k0evsoWqO8fSXWyb/jUHGmkqYTebGW0IpWdzQ=',
      'ec': 'nbW7oXN0etKJs1JoIVZ5hVXmRa/NVnY9yLXMdQeASjI=',
    };

    expected.forEach((name, pin) {
      test('for $name.pem with LF and CRLF line endings', () {
        final lf = File(
          'test/certs/$name.pem',
        ).readAsStringSync().replaceAll('\r\n', '\n');
        expect(CertificatePinGenerator.fromPemCertificate(lf), pin);
        expect(
          CertificatePinGenerator.fromPemCertificate(
            lf.replaceAll('\n', '\r\n'),
          ),
          pin,
        );
      });
    });

    test('and truncated certificates are refused', () {
      final der = base64.decode(
        File(
          'test/certs/good.pem',
        ).readAsLinesSync().where((line) => !line.startsWith('-----')).join(),
      );
      for (var length = 0; length < der.length; length++) {
        expect(
          CertificatePinGenerator.fromPemCertificate(
            base64.encode(der.sublist(0, length)),
          ),
          isNull,
          reason: 'truncated to $length bytes',
        );
      }
    });
  });

  group('fromAssetCertificates', () {
    TestWidgetsFlutterBinding.ensureInitialized();

    test('keeps a host pinned when its asset fails to load', () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMessageHandler('flutter/assets', (message) async {
        final key = utf8.decode(
          message!.buffer.asUint8List(
            message.offsetInBytes,
            message.lengthInBytes,
          ),
        );
        return key == 'present.pem'
            ? ByteData.sublistView(Uint8List.fromList([9, 1, 2, 3]), 1)
            : null;
      });
      addTearDown(
        () => messenger.setMockMessageHandler('flutter/assets', null),
      );

      final config = await CertificatePinConfig.fromAssetCertificates(
        pins: const {},
        certificateAssetPaths: const {
          'a.example.com': 'present.pem',
          'b.example.com': 'missing.pem',
        },
      );
      expect(config.legacyCertificates['a.example.com'], [1, 2, 3]);
      expect(config.legacyCertificates['b.example.com'], isEmpty);
    });
  });

  group('Security Validation', () {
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
