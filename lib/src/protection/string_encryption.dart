import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Encrypted string utilities to prevent static analysis
///
/// Uses authenticated encryption (HMAC-SHA256 in counter mode, then
/// HMAC-SHA256 over the result), so altered text or a wrong key is rejected.
///
/// This hides strings from someone searching the app binary. It can't protect a
/// key that ships in the same app: keep real secrets on your server.
///
/// Usage:
/// ```dart
/// // Generate encrypted value at build time
/// final encrypted = EncryptedString.encrypt('my-api-key', 'secret-key');
///
/// // Decrypt at runtime
/// final apiKey = EncryptedString.decode(encrypted, 'secret-key');
/// ```
class EncryptedString {
  EncryptedString._();

  // Not a base64 character, so text from before 1.1.0 never starts with this.
  static const _prefix = 'v2.';
  static const _saltLength = 16;
  static const _tagLength = 32;

  /// Encrypt a string (use at build time)
  static String encrypt(String plaintext, String key) {
    _checkKey(key);
    final random = Random.secure();
    final salt = List.generate(_saltLength, (_) => random.nextInt(256));
    final keys = _Keys(key, salt);
    final body = [...salt, ...keys.applyKeyStream(utf8.encode(plaintext))];
    return _prefix + base64.encode([...body, ...keys.tag(body)]);
  }

  /// Decrypt a string (use at runtime)
  ///
  /// Throws [FormatException] if [encrypted] was altered or [key] is wrong. Text
  /// encrypted before 1.1.0 still decrypts, but without that check: encrypt it
  /// again.
  static String decode(String encrypted, String key) {
    _checkKey(key);
    if (!encrypted.startsWith(_prefix)) return _decodeLegacy(encrypted, key);

    final data = base64.decode(encrypted.substring(_prefix.length));
    final bodyLength = data.length - _tagLength;
    if (bodyLength < _saltLength) {
      throw const FormatException('Failed to decrypt: too short');
    }
    final body = data.sublist(0, bodyLength);
    final keys = _Keys(key, body.sublist(0, _saltLength));
    if (!_equal(keys.tag(body), data.sublist(bodyLength))) {
      throw const FormatException('Failed to decrypt: wrong key or altered');
    }
    return utf8.decode(keys.applyKeyStream(body.sublist(_saltLength)));
  }

  static void _checkKey(String key) {
    if (key.isEmpty) throw ArgumentError.value(key, 'key', 'must not be empty');
  }

  static bool _equal(List<int> a, List<int> b) {
    var difference = a.length ^ b.length;
    for (var i = 0; i < a.length && i < b.length; i++) {
      difference |= a[i] ^ b[i];
    }
    return difference == 0;
  }

  static String _decodeLegacy(String encrypted, String key) {
    try {
      final keyBytes = _deriveKey(key);
      final combined = base64.decode(encrypted);

      final iv = combined.sublist(0, 16);
      final encryptedData = combined.sublist(16);

      final decrypted = _xorEncrypt(encryptedData, keyBytes, iv);
      return utf8.decode(decrypted);
    } catch (e) {
      throw FormatException('Failed to decrypt: $e');
    }
  }

  static Uint8List _deriveKey(String key) {
    final keyBytes = utf8.encode(key);
    final derived = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      derived[i] = keyBytes[i % keyBytes.length] ^ (i * 17);
    }
    return derived;
  }

  static Uint8List _xorEncrypt(List<int> data, Uint8List key, Uint8List iv) {
    final result = Uint8List(data.length);
    var keyStream = Uint8List.fromList(iv);

    for (var i = 0; i < data.length; i++) {
      if (i > 0 && i % 16 == 0) {
        keyStream = _updateKeyStream(keyStream, key);
      }
      result[i] = data[i] ^ keyStream[i % 16] ^ key[i % key.length];
    }
    return result;
  }

  static Uint8List _updateKeyStream(Uint8List current, Uint8List key) {
    final next = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      next[i] = current[i] ^ key[i % key.length] ^ (i + 1);
    }
    return next;
  }
}

/// Encryption and authentication keys for one message (HKDF-SHA256).
///
/// The random salt gives every message its own keys, so the counter can start at
/// zero each time.
class _Keys {
  final Hmac _encryption;
  final Hmac _authentication;

  factory _Keys(String key, List<int> salt) {
    final expand = Hmac(
      sha256,
      Hmac(sha256, salt).convert(utf8.encode(key)).bytes,
    );
    return _Keys._(
      Hmac(sha256, expand.convert([...utf8.encode('encrypt'), 1]).bytes),
      Hmac(sha256, expand.convert([...utf8.encode('authenticate'), 1]).bytes),
    );
  }

  _Keys._(this._encryption, this._authentication);

  List<int> tag(List<int> body) => _authentication.convert(body).bytes;

  Uint8List applyKeyStream(List<int> data) {
    final result = Uint8List(data.length);
    var block = const <int>[];
    for (var i = 0; i < data.length; i++) {
      if (i % 32 == 0) {
        final counter = ByteData(8)..setUint64(0, i ~/ 32);
        block = _encryption.convert(counter.buffer.asUint8List()).bytes;
      }
      result[i] = data[i] ^ block[i % 32];
    }
    return result;
  }
}

/// Obfuscated string that decrypts on first access
class ObfuscatedString {
  final String _encrypted;
  final String Function() _keyProvider;
  String? _cached;

  ObfuscatedString(this._encrypted, this._keyProvider);

  /// Get decrypted value (cached)
  String get value {
    _cached ??= EncryptedString.decode(_encrypted, _keyProvider());
    return _cached!;
  }

  /// Clear cached value
  void clear() => _cached = null;

  @override
  String toString() => '[OBFUSCATED]';
}

/// Secure string that clears itself
class SecureString {
  List<int>? _data;

  SecureString(String value) {
    _data = utf8.encode(value);
  }

  String get value {
    if (_data == null) throw StateError('SecureString cleared');
    return utf8.decode(_data!);
  }

  bool get isAvailable => _data != null;

  void clear() {
    if (_data != null) {
      for (var i = 0; i < _data!.length; i++) {
        _data![i] = 0;
      }
      _data = null;
    }
  }

  @override
  String toString() => '[SECURE]';
}
