import 'dart:async';
import 'dart:io';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter/services.dart' show rootBundle;
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

/// SSL Certificate Pinning configuration
///
/// Pinning is applied on top of normal TLS validation, never instead of it: the
/// server must have a trusted, unexpired certificate for the right hostname
/// *and* match a pin. To pin a server with a private CA or a self-signed
/// certificate, also pass a [SecurityContext] that trusts it.
class CertificatePinConfig {
  /// Map of hostname to SHA-256 pin hashes (Base64 encoded)
  ///
  /// Hostnames are exact (no wildcards) and case-insensitive. A host listed with
  /// no pins and no legacy certificate is always rejected.
  final Map<String, List<String>> pins;

  /// Optional legacy certificate bytes by hostname, in DER or PEM format.
  ///
  /// If a PEM file holds a chain, the first certificate (the server's) is used.
  ///
  /// This is a compatibility fallback for integrations that compare full cert
  /// bytes directly. Prefer SPKI pins in [pins] for rotation-friendly pinning.
  final Map<String, Uint8List> legacyCertificates;

  /// Whether to allow connection if pinning fails (dev only!)
  ///
  /// Ignored in release builds. Never skips normal TLS validation.
  final bool allowOnFailure;

  /// Whether to reject connections to hosts that are not configured here.
  ///
  /// When false (the default), HTTPS to those hosts gets normal TLS validation
  /// only, and plain HTTP is allowed unless [blockPlainHttp] is set. Plain HTTP
  /// to a pinned host is always rejected, unless [allowOnFailure] applies.
  final bool blockUnpinnedHosts;

  /// Whether to reject plain HTTP to every host, pinned or not.
  ///
  /// HTTPS to unpinned hosts still works. Applies even with [allowOnFailure].
  final bool blockPlainHttp;

  const CertificatePinConfig({
    required this.pins,
    this.legacyCertificates = const {},
    this.allowOnFailure = false,
    this.blockUnpinnedHosts = false,
    this.blockPlainHttp = false,
  });

  /// Development config - no pinning, normal TLS validation only
  factory CertificatePinConfig.development() {
    return const CertificatePinConfig(pins: {}, allowOnFailure: true);
  }

  /// Production config with pins
  factory CertificatePinConfig.production({
    required Map<String, List<String>> pins,
    Map<String, Uint8List> legacyCertificates = const {},
    bool blockUnpinnedHosts = false,
    bool blockPlainHttp = false,
  }) {
    return CertificatePinConfig(
      pins: pins,
      legacyCertificates: legacyCertificates,
      allowOnFailure: false,
      blockUnpinnedHosts: blockUnpinnedHosts,
      blockPlainHttp: blockPlainHttp,
    );
  }

  /// Convenience builder that loads legacy certificate bytes from Flutter assets.
  ///
  /// This mirrors paynow-style bootstrap integration where SPKI pins are primary
  /// and certificate bytes are a compatibility fallback.
  ///
  /// If an asset can't be loaded, its host stays pinned, so connections to it
  /// fail unless one of its [pins] matches.
  static Future<CertificatePinConfig> fromAssetCertificates({
    required Map<String, List<String>> pins,
    required Map<String, String> certificateAssetPaths,
    bool allowOnFailure = false,
    bool blockUnpinnedHosts = false,
    bool blockPlainHttp = false,
  }) async {
    final loaded = <String, Uint8List>{};
    for (final entry in certificateAssetPaths.entries) {
      try {
        final data = await rootBundle.load(entry.value);
        loaded[entry.key] = data.buffer.asUint8List(
          data.offsetInBytes,
          data.lengthInBytes,
        );
      } catch (e) {
        // Matches nothing. Without an entry the host would become unpinned.
        loaded[entry.key] = Uint8List(0);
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
      blockUnpinnedHosts: blockUnpinnedHosts,
      blockPlainHttp: blockPlainHttp,
    );
  }
}

/// HTTP client with certificate pinning
///
/// Connects directly, ignoring any proxy configured in the environment.
class PinnedHttpClient {
  late final HttpClient _httpClient;
  late final http.Client _client;

  /// Pass [context] to trust a private CA or a self-signed certificate.
  PinnedHttpClient({
    required CertificatePinConfig config,
    SecurityContext? context,
  }) {
    _httpClient = HttpClient(context: context);
    _applyPinning(_httpClient, context, _PinnedCertificateValidator(config));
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

/// Called the first time each pinned host is blocked by a pin mismatch.
///
/// Later blocks of that host are not reported, because apps keep retrying.
/// [serverPin] is the SPKI pin of the certificate the server sent, or null if it
/// can't be read. [issuer] is that certificate's issuer. Together they show
/// whether the certificate was renewed or the connection was intercepted.
typedef PinMismatchCallback = void Function(
  String host,
  String? serverPin,
  String? issuer,
);

/// Global HttpOverrides implementation for SSL pinning.
///
/// Projects can set:
/// `HttpOverrides.global = PinnedHttpOverrides(config: config);`
///
/// Do not replace `connectionFactory` on the resulting clients: that removes
/// pinning.
class PinnedHttpOverrides extends HttpOverrides {
  final _PinnedCertificateValidator _validator;

  /// [onPinMismatch] is called when a trusted certificate is blocked because it
  /// matches no pin, for example to report it. See [PinMismatchCallback].
  PinnedHttpOverrides({
    required CertificatePinConfig config,
    PinMismatchCallback? onPinMismatch,
  }) : _validator = _PinnedCertificateValidator(config, onPinMismatch);

  @override
  HttpClient createHttpClient(SecurityContext? context) {
    final client = super.createHttpClient(context);
    _applyPinning(client, context, _validator);
    return client;
  }
}

/// Makes [client] check pins after the TLS handshake and before any request
/// data is sent.
///
/// `badCertificateCallback` can't do this: Dart only calls it for certificates
/// that already failed validation.
void _applyPinning(
  HttpClient client,
  SecurityContext? context,
  _PinnedCertificateValidator validator,
) {
  client.findProxy = (_) => 'DIRECT';
  client.connectionFactory = (uri, proxyHost, proxyPort) async {
    final isHttps = uri.isScheme('https');
    // WebSocket.connect passes port 0 for ws:// and wss:// URLs without a port.
    final port = uri.port != 0
        ? uri.port
        : (isHttps ? HttpClient.defaultHttpsPort : HttpClient.defaultHttpPort);

    if (!isHttps) {
      if (validator.blockPlainHttp) {
        throw HandshakeException('HTTPS is required (host: ${uri.host})');
      }
      // There is no certificate to check, so this counts as a pin failure.
      if (validator.requiresCheck(uri.host) &&
          !validator.isAllowed(null, uri.host)) {
        throw HandshakeException(
          'Certificate pinning requires HTTPS (host: ${uri.host})',
        );
      }
      return Socket.startConnect(proxyHost ?? uri.host, proxyPort ?? port);
    }

    final requiresCheck = validator.requiresCheck(uri.host);
    if (proxyHost != null) {
      // Only happens if the app replaced findProxy. HttpClient does the TLS
      // handshake itself after this, where the certificate can't be checked.
      if (requiresCheck) {
        throw HandshakeException(
          'Certificate pinning does not support proxies (host: ${uri.host})',
        );
      }
      return Socket.startConnect(proxyHost, proxyPort!);
    }

    final task = await SecureSocket.startConnect(
      uri.host,
      port,
      context: context,
    );
    if (!requiresCheck) return task;

    // HttpClient only applies connectionTimeout after this function returns.
    final timeout = client.connectionTimeout;
    final SecureSocket socket;
    try {
      socket = await (timeout == null
          ? task.socket
          : task.socket.timeout(timeout));
    } on TimeoutException {
      task.cancel();
      throw SocketException(
        'HTTP connection timed out after $timeout, '
        'host: ${uri.host}, port: $port',
      );
    }

    final certificate = socket.peerCertificate;
    if (!validator.isAllowed(certificate, uri.host)) {
      socket.destroy();
      final hint = validator.hasOldPin(certificate, uri.host)
          ? '. Its pin was generated by app_fortress before 1.1.0 and is not '
              'valid: generate it again'
          : '';
      throw HandshakeException(
        'Certificate pin validation failed for host: ${uri.host}$hint',
      );
    }
    return task;
  };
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
      final derCert = _decodePem(pemCertificate, 'CERTIFICATE');
      if (derCert == null) return null;

      final spki = _extractSpki(derCert);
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
      final publicKeyDer = _decodePem(pemPublicKey, 'PUBLIC KEY');
      if (publicKeyDer == null) return null;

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
}

/// Decode the first PEM block labelled [label], or bare base64 without headers.
///
/// Returns null if there is no such block. Throws [FormatException] if the
/// content is not valid base64.
Uint8List? _decodePem(String pem, String label) {
  final block = RegExp(
    '-----BEGIN $label-----(.*?)-----END $label-----',
    dotAll: true,
  ).firstMatch(pem);
  if (block == null && pem.contains('-----BEGIN')) return null;

  final body = (block?.group(1) ?? pem).replaceAll(RegExp(r'\s'), '');
  return body.isEmpty ? null : base64.decode(body);
}

/// Extract the complete DER-encoded Subject Public Key Info (header included,
/// as RFC 7469 requires) from a DER certificate.
///
/// Returns null if the certificate is malformed.
Uint8List? _extractSpki(Uint8List derCert) {
  try {
    final parser = _DerParser(derCert)
      ..enterSequence() // Certificate
      ..enterSequence(); // TBSCertificate

    // Optional version (context tag [0])
    if (parser.peekTag() == 0xa0) parser.skipElement();

    // serialNumber, signature, issuer, validity, subject
    for (var i = 0; i < 5; i++) {
      parser.skipElement();
    }

    if (parser.peekTag() != _DerParser.sequenceTag) return null;
    final start = parser.position;
    parser.skipElement();
    return derCert.sublist(start, parser.position);
  } on FormatException {
    return null;
  }
}

/// Simple DER (Distinguished Encoding Rules) parser for X.509 certificates
///
/// Only implements the subset needed for SPKI extraction. Throws
/// [FormatException] on malformed input.
class _DerParser {
  static const sequenceTag = 0x30;

  final Uint8List _data;
  int _position = 0;

  _DerParser(this._data);

  int get position => _position;

  /// Peek at the current tag without advancing position
  int peekTag() {
    if (_position >= _data.length) {
      throw const FormatException('Unexpected end of DER data');
    }
    return _data[_position];
  }

  /// Move to the first byte of the content of the SEQUENCE at this position
  void enterSequence() {
    if (peekTag() != sequenceTag) {
      throw const FormatException('Expected a DER SEQUENCE');
    }
    _position++;
    _readLength();
  }

  /// Skip the current DER element (tag + length + content)
  void skipElement() {
    peekTag();
    _position++;
    final length = _readLength();
    _position += length;
  }

  /// Read a DER length and check that the content fits in the data
  ///
  /// - If bit 7 is 0: length is 0-127 (short form)
  /// - If bit 7 is 1: bits 0-6 indicate number of length bytes (long form)
  int _readLength() {
    var length = peekTag();
    _position++;

    if ((length & 0x80) != 0) {
      final numBytes = length & 0x7f;
      if (numBytes == 0 || numBytes > 4) {
        throw const FormatException('Unsupported DER length');
      }
      length = 0;
      for (var i = 0; i < numBytes; i++) {
        length = (length << 8) | peekTag();
        _position++;
      }
    }

    if (length > _data.length - _position) {
      throw const FormatException('DER length exceeds the data');
    }
    return length;
  }
}

class _PinnedCertificateValidator {
  final bool _allowOnFailure;
  final bool _blockUnpinnedHosts;
  final bool blockPlainHttp;
  final Map<String, Set<String>> _pins = {};
  final Map<String, Uint8List> _legacyCertificates = {};
  final PinMismatchCallback? _onPinMismatch;
  final Set<String> _reportedHosts = {};

  _PinnedCertificateValidator(CertificatePinConfig config,
      [this._onPinMismatch])
      : _allowOnFailure = config.allowOnFailure && !kReleaseMode,
        _blockUnpinnedHosts = config.blockUnpinnedHosts,
        blockPlainHttp = config.blockPlainHttp {
    config.pins.forEach((host, pins) {
      _pins
          .putIfAbsent(_normalizeHost(host), () => {})
          .addAll(pins.map((pin) => pin.trim()));
    });
    config.legacyCertificates.forEach((host, bytes) {
      _legacyCertificates[_normalizeHost(host)] = _toDer(bytes);
    });
  }

  /// Whether connections to [host] must go through [isAllowed].
  bool requiresCheck(String host) => _blockUnpinnedHosts || _isPinned(host);

  bool _isPinned(String host) {
    final key = _normalizeHost(host);
    return _pins.containsKey(key) || _legacyCertificates.containsKey(key);
  }

  /// Whether a connection to [host], whose certificate [cert] has already
  /// passed normal TLS validation, may be used.
  bool isAllowed(X509Certificate? cert, String host) {
    if (cert != null && _matches(cert.der, _normalizeHost(host))) {
      _logInfo('Certificate pin validated successfully for host: $host');
      return true;
    }

    final reason = _isPinned(host)
        ? 'Certificate pin validation FAILED for host: $host'
        : 'No pins configured for host: $host';
    if (_allowOnFailure) {
      _logWarning('$reason (allowing due to dev mode)');
      return true;
    }
    _logError('$reason (blocking)');
    if (cert != null && _isPinned(host)) _reportMismatch(cert, host);
    return false;
  }

  void _reportMismatch(X509Certificate cert, String host) {
    final onPinMismatch = _onPinMismatch;
    if (onPinMismatch == null || !_reportedHosts.add(_normalizeHost(host))) {
      return;
    }
    final spki = _extractSpki(cert.der);
    try {
      onPinMismatch(host, spki == null ? null : _hash(spki), cert.issuer);
    } catch (e) {
      // A failing reporter must not change how the connection is rejected.
      _logError('onPinMismatch threw: $e');
    }
  }

  bool _matches(Uint8List der, String host) {
    final pins = _pins[host] ?? const <String>{};
    final spki = _extractSpki(der);
    if (spki != null && pins.contains(_hash(spki))) return true;
    if (pins.contains(_hash(der))) return true;

    final legacy = _legacyCertificates[host];
    return legacy != null && _bytesEqual(der, legacy);
  }

  /// Whether [host] has a pin that `CertificatePinGenerator.fromPemCertificate`
  /// made for [cert] before 1.1.0.
  ///
  /// It hashed only the header of the key, which is the same for every key of
  /// that type and size, so such a pin must never be accepted.
  bool hasOldPin(X509Certificate? cert, String host) {
    final spki = cert == null ? null : _extractSpki(cert.der);
    if (spki == null) return false;
    final lengthBytes = (spki[1] & 0x80) == 0 ? 0 : spki[1] & 0x7f;
    final header = Uint8List.sublistView(spki, 0, 2 + lengthBytes);
    return _pins[_normalizeHost(host)]?.contains(_hash(header)) ?? false;
  }

  static String _hash(Uint8List bytes) =>
      base64.encode(sha256.convert(bytes).bytes);

  /// Lowercase, without the trailing dot of a fully qualified name.
  static String _normalizeHost(String host) {
    final value = host.trim().toLowerCase();
    return value.endsWith('.') ? value.substring(0, value.length - 1) : value;
  }

  /// Converts PEM to DER. Input that is neither is returned as it is, and then
  /// matches no certificate.
  static Uint8List _toDer(Uint8List bytes) {
    if (bytes.isEmpty || bytes.first == _DerParser.sequenceTag) return bytes;
    try {
      final text = utf8.decode(bytes, allowMalformed: true);
      return _decodePem(text, 'CERTIFICATE') ?? bytes;
    } on FormatException {
      return bytes;
    }
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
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
