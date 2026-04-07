import 'dart:io';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

/// SSL Certificate Pinning configuration
class CertificatePinConfig {
  /// Map of hostname to SHA-256 pin hashes (Base64 encoded)
  final Map<String, List<String>> pins;

  /// Optional legacy certificate bytes by hostname.
  ///
  /// This is a compatibility fallback for integrations that compare full cert
  /// bytes directly. Prefer SPKI pins in [pins] for rotation-friendly pinning.
  final Map<String, Uint8List> legacyCertificates;

  /// Whether to allow connection if pinning fails (dev only!)
  final bool allowOnFailure;

  const CertificatePinConfig({
    required this.pins,
    this.legacyCertificates = const {},
    this.allowOnFailure = false,
  });

  /// Development config - no pinning
  factory CertificatePinConfig.development() {
    return const CertificatePinConfig(pins: {}, allowOnFailure: true);
  }

  /// Production config with pins
  factory CertificatePinConfig.production({
    required Map<String, List<String>> pins,
    Map<String, Uint8List> legacyCertificates = const {},
  }) {
    return CertificatePinConfig(
      pins: pins,
      legacyCertificates: legacyCertificates,
      allowOnFailure: false,
    );
  }

  /// Convenience builder that loads legacy certificate bytes from Flutter assets.
  ///
  /// This mirrors paynow-style bootstrap integration where SPKI pins are primary
  /// and certificate bytes are a compatibility fallback.
  static Future<CertificatePinConfig> fromAssetCertificates({
    required Map<String, List<String>> pins,
    required Map<String, String> certificateAssetPaths,
    bool allowOnFailure = false,
  }) async {
    final loaded = <String, Uint8List>{};
    for (final entry in certificateAssetPaths.entries) {
      try {
        final data = await rootBundle.load(entry.value);
        loaded[entry.key] = data.buffer.asUint8List();
      } catch (e) {
        developer.log(
          'Failed loading certificate asset for ${entry.key}: ${entry.value} ($e)',
          name: 'SSLPinning',
          level: 1000,
        );
      }
    }

    return CertificatePinConfig(
      pins: pins,
      legacyCertificates: loaded,
      allowOnFailure: allowOnFailure,
    );
  }
}

/// HTTP client with certificate pinning
class PinnedHttpClient {
  final CertificatePinConfig _config;
  late final _PinnedCertificateValidator _validator;
  late final HttpClient _httpClient;
  late final http.Client _client;

  PinnedHttpClient({required CertificatePinConfig config}) : _config = config {
    _validator = _PinnedCertificateValidator(_config);
    _httpClient = HttpClient()
      ..badCertificateCallback = _validator.validateCertificate;
    _client = IOClient(_httpClient);
  }

  /// Get the pinned HTTP client
  http.Client get client => _client;

  /// Close the client
  void close() {
    _client.close();
    _httpClient.close();
  }
}

/// Global HttpOverrides implementation for SSL pinning.
///
/// Projects can set:
/// `HttpOverrides.global = PinnedHttpOverrides(config: config);`
class PinnedHttpOverrides extends HttpOverrides {
  final CertificatePinConfig _config;
  late final _PinnedCertificateValidator _validator;

  PinnedHttpOverrides({required CertificatePinConfig config}) : _config = config {
    _validator = _PinnedCertificateValidator(_config);
  }

  @override
  HttpClient createHttpClient(SecurityContext? context) {
    final client = super.createHttpClient(context);
    client.badCertificateCallback = _validator.validateCertificate;
    return client;
  }
}

/// Generate certificate pins from PEM-encoded certificates or public keys
///
/// Example usage:
/// ```dart
/// // From PEM certificate file
/// final pemCert = await File('server-cert.pem').readAsString();
/// final pin = CertificatePinGenerator.fromPemCertificate(pemCert);
///
/// // From PEM public key
/// final pemPubKey = await File('server-pubkey.pem').readAsString();
/// final pin = CertificatePinGenerator.fromPemPublicKey(pemPubKey);
/// ```
///
/// Or generate pins using OpenSSL:
/// ```bash
/// # Method 1: From certificate file
/// openssl x509 -in server.crt -pubkey -noout | \
///   openssl pkey -pubin -outform der | \
///   openssl dgst -sha256 -binary | \
///   openssl enc -base64
///
/// # Method 2: From live server
/// openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null | \
///   openssl x509 -pubkey -noout | \
///   openssl pkey -pubin -outform der | \
///   openssl dgst -sha256 -binary | \
///   openssl enc -base64
/// ```
abstract class CertificatePinGenerator {
  /// Generate pin from PEM-encoded certificate
  ///
  /// Extracts the Subject Public Key Info and computes SHA-256 hash
  static String? fromPemCertificate(String pemCertificate) {
    try {
      // Remove PEM headers and decode base64
      final lines = pemCertificate.split('\n');
      final base64Lines = lines
          .where((line) =>
              !line.startsWith('-----BEGIN') &&
              !line.startsWith('-----END') &&
              line.trim().isNotEmpty)
          .join('');

      final derCert = base64.decode(base64Lines);

      // Extract SPKI from certificate
      final spki = _extractSPKI(derCert);
      if (spki == null) return null;

      // Hash SPKI with SHA-256
      final digest = sha256.convert(spki);
      return base64.encode(digest.bytes);
    } catch (e) {
      developer.log(
        'Error generating pin from certificate: $e',
        name: 'CertificatePinGenerator',
        level: 1000,
      );
      return null;
    }
  }

  /// Generate pin from PEM-encoded public key
  ///
  /// Hashes the public key directly (it's already in DER format after base64 decode)
  static String? fromPemPublicKey(String pemPublicKey) {
    try {
      // Remove PEM headers and decode base64
      final lines = pemPublicKey.split('\n');
      final base64Lines = lines
          .where((line) =>
              !line.startsWith('-----BEGIN') &&
              !line.startsWith('-----END') &&
              line.trim().isNotEmpty)
          .join('');

      final publicKeyDer = base64.decode(base64Lines);

      // Hash public key with SHA-256
      final digest = sha256.convert(publicKeyDer);
      return base64.encode(digest.bytes);
    } catch (e) {
      developer.log(
        'Error generating pin from public key: $e',
        name: 'CertificatePinGenerator',
        level: 1000,
      );
      return null;
    }
  }

  /// Extract Subject Public Key Info from DER certificate
  static Uint8List? _extractSPKI(Uint8List derCert) {
    try {
      final parser = _DerParser(derCert);

      // Parse outer SEQUENCE (Certificate)
      if (!parser.readSequence()) return null;

      // Parse TBSCertificate SEQUENCE
      if (!parser.readSequence()) return null;

      // Skip version if present (context tag [0])
      if (parser.peekTag() == 0xa0) {
        parser.skipElement();
      }

      // Skip serialNumber, signature, issuer, validity, subject
      for (var i = 0; i < 5; i++) {
        parser.skipElement();
      }

      // Extract subjectPublicKeyInfo
      final spkiStart = parser.position;
      if (!parser.readSequence()) return null;
      final spkiEnd = parser.position;

      return derCert.sublist(spkiStart, spkiEnd);
    } catch (e) {
      return null;
    }
  }
}

/// Simple DER (Distinguished Encoding Rules) parser for X.509 certificates
///
/// Only implements the subset needed for SPKI extraction
class _DerParser {
  final Uint8List _data;
  int _position = 0;

  _DerParser(this._data);

  int get position => _position;

  /// Peek at the current tag without advancing position
  int peekTag() {
    if (_position >= _data.length) return -1;
    return _data[_position];
  }

  /// Read a SEQUENCE tag and its content length
  ///
  /// Returns true if successful, false otherwise
  /// Advances position to the first byte after the tag+length
  bool readSequence() {
    if (_position >= _data.length) return false;

    final tag = _data[_position];
    if (tag != 0x30) return false; // 0x30 = SEQUENCE tag

    _position++;
    final length = _readLength();
    if (length < 0) return false;

    return true;
  }

  /// Skip the current DER element (tag + length + content)
  void skipElement() {
    if (_position >= _data.length) return;

    // Skip tag
    _position++;

    // Read and skip length + content
    final length = _readLength();
    if (length >= 0) {
      _position += length;
    }
  }

  /// Read DER length encoding
  ///
  /// DER uses variable-length encoding:
  /// - If bit 7 is 0: length is 0-127 (short form)
  /// - If bit 7 is 1: bits 0-6 indicate number of length bytes (long form)
  int _readLength() {
    if (_position >= _data.length) return -1;

    int length = _data[_position++];

    // Short form (length 0-127)
    if ((length & 0x80) == 0) {
      return length;
    }

    // Long form
    final numBytes = length & 0x7f;
    if (numBytes > 4 || _position + numBytes > _data.length) {
      return -1; // Invalid or too large
    }

    length = 0;
    for (var i = 0; i < numBytes; i++) {
      length = (length << 8) | _data[_position++];
    }

    return length;
  }
}

class _PinnedCertificateValidator {
  final CertificatePinConfig _config;

  _PinnedCertificateValidator(this._config);

  bool validateCertificate(X509Certificate cert, String host, int port) {
    final normalizedHost = host.toLowerCase().trim();
    final hostPins = _config.pins[normalizedHost] ?? _config.pins[host];
    final pins = hostPins ?? const <String>[];
    final legacyCert =
        _config.legacyCertificates[normalizedHost] ??
        _config.legacyCertificates[host];

    if ((hostPins == null || hostPins.isEmpty) && legacyCert == null) {
      if (_config.allowOnFailure) {
        _logWarning('No pins configured for host: $host (allowing due to dev mode)');
        return true;
      } else {
        _logError('No pins configured for host: $host (blocking)');
        return false;
      }
    }

    try {
      final spki = _extractSubjectPublicKeyInfo(cert.der);
      if (spki != null) {
        final digest = sha256.convert(spki);
        final publicKeyHash = base64.encode(digest.bytes);
        if (pins.contains(publicKeyHash)) {
          _logInfo('Certificate SPKI pin validated successfully for host: $host');
          return true;
        }
      } else {
        _logWarning(
          'Failed to extract SPKI from certificate for host: $host; '
          'trying certificate hash fallback',
        );
      }

      final certHash = _extractCertificateHash(cert.der);
      if (certHash != null && pins.contains(certHash)) {
        _logInfo('Certificate hash pin validated successfully for host: $host');
        return true;
      }

      if (legacyCert != null && _validateCertificateBytes(cert.der, legacyCert)) {
        _logInfo('Legacy certificate bytes validated successfully for host: $host');
        return true;
      }

      _logError(
        'Certificate pin validation FAILED for host: $host\n'
        'Expected one of: ${pins.join(", ")}\n'
        'Got neither matching SPKI pin, certificate hash pin, nor legacy cert bytes',
      );

      if (_config.allowOnFailure) {
        _logWarning('Allowing connection despite pin mismatch (dev mode)');
        return true;
      }
      return false;
    } catch (e, stackTrace) {
      _logError('Error validating certificate for host: $host - $e\n$stackTrace');
      return _config.allowOnFailure;
    }
  }

  Uint8List? _extractSubjectPublicKeyInfo(Uint8List derCert) {
    try {
      final parser = _DerParser(derCert);
      if (!parser.readSequence()) return null;
      if (!parser.readSequence()) return null;

      if (parser.peekTag() == 0xa0) {
        parser.skipElement();
      }
      parser.skipElement();
      parser.skipElement();
      parser.skipElement();
      parser.skipElement();
      parser.skipElement();

      final spkiStart = parser.position;
      if (!parser.readSequence()) return null;
      final spkiEnd = parser.position;
      return derCert.sublist(spkiStart, spkiEnd);
    } catch (e) {
      _logError('DER parsing error: $e');
      return null;
    }
  }

  String? _extractCertificateHash(Uint8List derCert) {
    try {
      final digest = sha256.convert(derCert);
      return base64.encode(digest.bytes);
    } catch (_) {
      return null;
    }
  }

  bool _validateCertificateBytes(Uint8List certBytes, Uint8List expected) {
    if (certBytes.length != expected.length) return false;
    for (var i = 0; i < certBytes.length; i++) {
      if (certBytes[i] != expected[i]) return false;
    }
    return true;
  }

  void _logInfo(String message) {
    assert(() {
      developer.log(message, name: 'SSLPinning', level: 800);
      return true;
    }());
  }

  void _logWarning(String message) {
    assert(() {
      developer.log(message, name: 'SSLPinning', level: 900);
      return true;
    }());
  }

  void _logError(String message) {
    developer.log(message, name: 'SSLPinning', level: 1000);
  }
}
