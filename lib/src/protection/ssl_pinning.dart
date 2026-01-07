import 'dart:io';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

/// SSL Certificate Pinning configuration
class CertificatePinConfig {
  /// Map of hostname to SHA-256 pin hashes (Base64 encoded)
  final Map<String, List<String>> pins;

  /// Whether to allow connection if pinning fails (dev only!)
  final bool allowOnFailure;

  const CertificatePinConfig({
    required this.pins,
    this.allowOnFailure = false,
  });

  /// Development config - no pinning
  factory CertificatePinConfig.development() {
    return const CertificatePinConfig(pins: {}, allowOnFailure: true);
  }

  /// Production config with pins
  factory CertificatePinConfig.production({
    required Map<String, List<String>> pins,
  }) {
    return CertificatePinConfig(pins: pins, allowOnFailure: false);
  }
}

/// HTTP client with certificate pinning
class PinnedHttpClient {
  final CertificatePinConfig _config;
  late final HttpClient _httpClient;
  late final http.Client _client;

  PinnedHttpClient({required CertificatePinConfig config}) : _config = config {
    _httpClient = HttpClient()..badCertificateCallback = _validateCertificate;
    _client = IOClient(_httpClient);
  }

  /// Get the pinned HTTP client
  http.Client get client => _client;

  bool _validateCertificate(X509Certificate cert, String host, int port) {
    final hostPins = _config.pins[host];

    // If no pins configured for this host, allow or deny based on config
    if (hostPins == null || hostPins.isEmpty) {
      if (_config.allowOnFailure) {
        _logWarning('No pins configured for host: $host (allowing due to dev mode)');
        return true;
      } else {
        _logError('No pins configured for host: $host (blocking)');
        return false;
      }
    }

    try {
      // Extract Subject Public Key Info (SPKI) from certificate
      final spki = _extractSubjectPublicKeyInfo(cert.der);

      if (spki == null) {
        _logError('Failed to extract SPKI from certificate for host: $host');
        return _config.allowOnFailure;
      }

      // Compute SHA-256 hash of SPKI
      final digest = sha256.convert(spki);
      final publicKeyHash = base64.encode(digest.bytes);

      // Check if the hash matches any of the configured pins
      final isValid = hostPins.contains(publicKeyHash);

      if (isValid) {
        _logInfo('Certificate pin validated successfully for host: $host');
        return true;
      } else {
        _logError(
          'Certificate pin validation FAILED for host: $host\n'
          'Expected one of: ${hostPins.join(", ")}\n'
          'Got: $publicKeyHash'
        );

        if (_config.allowOnFailure) {
          _logWarning('Allowing connection despite pin mismatch (dev mode)');
          return true;
        }
        return false;
      }
    } catch (e, stackTrace) {
      _logError('Error validating certificate for host: $host - $e\n$stackTrace');
      return _config.allowOnFailure;
    }
  }

  /// Extract Subject Public Key Info (SPKI) from DER-encoded certificate
  ///
  /// The SPKI is the TBSCertificate.subjectPublicKeyInfo field in X.509 certificates
  /// This is what should be pinned according to RFC 7469
  Uint8List? _extractSubjectPublicKeyInfo(Uint8List derCert) {
    try {
      // Parse DER certificate structure
      // X.509 Certificate is: SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
      // We need to extract the subjectPublicKeyInfo from tbsCertificate

      final parser = _DerParser(derCert);

      // Parse outer SEQUENCE (Certificate)
      if (!parser.readSequence()) return null;

      // Parse TBSCertificate SEQUENCE
      if (!parser.readSequence()) return null;

      // TBSCertificate structure:
      // - version [0] EXPLICIT (optional)
      // - serialNumber
      // - signature (algorithm)
      // - issuer
      // - validity
      // - subject
      // - subjectPublicKeyInfo <- This is what we want

      // Skip version if present (context tag [0])
      if (parser.peekTag() == 0xa0) {
        parser.skipElement();
      }

      // Skip serialNumber (INTEGER)
      parser.skipElement();

      // Skip signature algorithm (SEQUENCE)
      parser.skipElement();

      // Skip issuer (SEQUENCE)
      parser.skipElement();

      // Skip validity (SEQUENCE)
      parser.skipElement();

      // Skip subject (SEQUENCE)
      parser.skipElement();

      // Now we're at subjectPublicKeyInfo (SEQUENCE)
      final spkiStart = parser.position;
      if (!parser.readSequence()) return null;
      final spkiEnd = parser.position;

      // Extract the SPKI bytes (including the SEQUENCE tag and length)
      return derCert.sublist(spkiStart, spkiEnd);
    } catch (e) {
      _logError('DER parsing error: $e');
      return null;
    }
  }

  void _logInfo(String message) {
    // Only log in debug mode to avoid leaking info in production
    assert(() {
      developer.log(
        message,
        name: 'SSLPinning',
        level: 800, // INFO level
      );
      return true;
    }());
  }

  void _logWarning(String message) {
    assert(() {
      developer.log(
        message,
        name: 'SSLPinning',
        level: 900, // WARNING level
      );
      return true;
    }());
  }

  void _logError(String message) {
    // Always log errors, even in production, for security auditing
    developer.log(
      message,
      name: 'SSLPinning',
      level: 1000, // ERROR level
    );
  }

  /// Close the client
  void close() {
    _client.close();
    _httpClient.close();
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
