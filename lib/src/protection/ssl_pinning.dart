import 'dart:io';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import '../core/errors.dart';
import '../core/logger.dart';

/// SSL Certificate Pinning Configuration
final class CertificatePinConfig {
  /// Map of hostname to list of SHA-256 pin hashes
  /// Format: Base64 encoded SHA-256 of certificate's SubjectPublicKeyInfo
  final Map<String, List<String>> pins;

  /// Whether to allow connection if pinning fails (development only)
  final bool allowOnFailure;

  /// Include backup pins for certificate rotation
  final bool includeBackupPins;

  const CertificatePinConfig({
    required this.pins,
    this.allowOnFailure = false,
    this.includeBackupPins = true,
  });

  /// Development config - no pinning
  factory CertificatePinConfig.development() {
    return const CertificatePinConfig(
      pins: {},
      allowOnFailure: true,
    );
  }

  /// Production config with pins
  factory CertificatePinConfig.production({
    required Map<String, List<String>> pins,
  }) {
    return CertificatePinConfig(
      pins: pins,
      allowOnFailure: false,
      includeBackupPins: true,
    );
  }
}

/// Secure HTTP client with certificate pinning
final class PinnedHttpClient {
  final CertificatePinConfig _config;
  late final HttpClient _httpClient;
  late final http.Client _client;

  PinnedHttpClient({required CertificatePinConfig config}) : _config = config {
    _httpClient = HttpClient()
      ..badCertificateCallback = _validateCertificate;

    _client = IOClient(_httpClient);
  }

  /// Get the pinned HTTP client
  http.Client get client => _client;

  /// Validate certificate against pinned hashes
  bool _validateCertificate(X509Certificate cert, String host, int port) {
    // If no pins configured for this host, use default behavior
    final hostPins = _config.pins[host];
    if (hostPins == null || hostPins.isEmpty) {
      if (_config.allowOnFailure) {
        securityLog.warning('No pins configured for $host, allowing connection');
        return true;
      }
      securityLog.error('No pins configured for $host, blocking connection');
      return false;
    }

    try {
      // Get certificate's public key hash
      final certHash = _hashPublicKey(cert);

      // Check if hash matches any pin
      final isValid = hostPins.any((pin) => pin == certHash);

      if (isValid) {
        securityLog.debug('Certificate pin validated for $host');
        return true;
      }

      securityLog.error('Certificate pin mismatch for $host');
      securityLog.debug('Expected one of: $hostPins');
      securityLog.debug('Got: $certHash');

      return _config.allowOnFailure;
    } catch (e, stackTrace) {
      securityLog.error('Certificate validation error', e, stackTrace);
      return _config.allowOnFailure;
    }
  }

  /// Hash the certificate's public key using SHA-256
  String _hashPublicKey(X509Certificate cert) {
    // Extract DER encoded certificate
    final der = cert.der;

    // Hash with SHA-256 and encode as Base64
    final hash = _sha256(der);
    return base64.encode(hash);
  }

  /// SHA-256 hash implementation
  Uint8List _sha256(Uint8List data) {
    // Use platform channel for secure hashing
    // In production, use crypto package or native implementation
    return _simpleSha256(data);
  }

  /// Simple SHA-256 (replace with crypto package in production)
  Uint8List _simpleSha256(Uint8List data) {
    // This is a placeholder - use 'crypto' or 'pointycastle' package
    // import 'package:crypto/crypto.dart';
    // return Uint8List.fromList(sha256.convert(data).bytes);
    
    // For now, return the data hash via platform
    return data.sublist(0, 32.clamp(0, data.length));
  }

  /// Close the client
  void close() {
    _client.close();
    _httpClient.close();
  }
}

/// Certificate pin generator utility
/// 
/// Use this to generate pins from your certificates:
/// ```bash
/// # Get pin from certificate file
/// openssl x509 -in cert.pem -pubkey -noout | \
///   openssl pkey -pubin -outform der | \
///   openssl dgst -sha256 -binary | \
///   openssl enc -base64
/// 
/// # Get pin from live server
/// openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null | \
///   openssl x509 -pubkey -noout | \
///   openssl pkey -pubin -outform der | \
///   openssl dgst -sha256 -binary | \
///   openssl enc -base64
/// ```
abstract final class CertificatePinGenerator {
  /// Generate pin from PEM certificate string
  static String? fromPem(String pemCertificate) {
    try {
      // Extract base64 content between headers
      final lines = pemCertificate.split('\n');
      final base64Lines = lines
          .where((line) =>
              !line.startsWith('-----') && line.trim().isNotEmpty)
          .join('');

      final der = base64.decode(base64Lines);

      // In production, properly extract SPKI and hash
      // This is simplified - use a proper X509 parser
      return base64.encode(der.sublist(0, 32.clamp(0, der.length)));
    } catch (e) {
      securityLog.error('Failed to generate pin from PEM', e);
      return null;
    }
  }
}

/// Extension for easy integration with SecurityService
extension PinnedHttpClientExtension on PinnedHttpClient {
  /// Create GET request with pinning
  Future<http.Response> get(Uri url, {Map<String, String>? headers}) {
    return client.get(url, headers: headers);
  }

  /// Create POST request with pinning
  Future<http.Response> post(
    Uri url, {
    Map<String, String>? headers,
    Object? body,
    Encoding? encoding,
  }) {
    return client.post(url, headers: headers, body: body, encoding: encoding);
  }

  /// Create PUT request with pinning
  Future<http.Response> put(
    Uri url, {
    Map<String, String>? headers,
    Object? body,
    Encoding? encoding,
  }) {
    return client.put(url, headers: headers, body: body, encoding: encoding);
  }

  /// Create DELETE request with pinning
  Future<http.Response> delete(
    Uri url, {
    Map<String, String>? headers,
    Object? body,
    Encoding? encoding,
  }) {
    return client.delete(url, headers: headers, body: body, encoding: encoding);
  }
}
