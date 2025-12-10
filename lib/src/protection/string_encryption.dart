import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

/// Encrypted string storage to prevent static analysis
/// 
/// Usage:
/// ```dart
/// // Instead of:
/// const apiKey = 'sk-1234567890abcdef';
/// 
/// // Use:
/// final apiKey = EncryptedString.decode('base64_encrypted_value', _key);
/// ```
/// 
/// Generate encrypted values at build time using the [encrypt] method,
/// then use [decode] at runtime.
final class EncryptedString {
  EncryptedString._();

  /// Encrypt a string for embedding in code
  /// Run this at build time, not runtime
  static String encrypt(String plaintext, String key) {
    final keyBytes = _deriveKey(key);
    final plaintextBytes = utf8.encode(plaintext);
    
    // Generate random IV
    final random = Random.secure();
    final iv = Uint8List.fromList(
      List.generate(16, (_) => random.nextInt(256)),
    );

    // XOR encryption with key stream
    final encrypted = _xorEncrypt(plaintextBytes, keyBytes, iv);

    // Combine IV + encrypted data
    final combined = Uint8List(iv.length + encrypted.length);
    combined.setRange(0, iv.length, iv);
    combined.setRange(iv.length, combined.length, encrypted);

    return base64.encode(combined);
  }

  /// Decrypt a string at runtime
  static String decode(String encrypted, String key) {
    try {
      final keyBytes = _deriveKey(key);
      final combined = base64.decode(encrypted);

      // Extract IV and encrypted data
      final iv = combined.sublist(0, 16);
      final encryptedData = combined.sublist(16);

      // Decrypt
      final decrypted = _xorEncrypt(encryptedData, keyBytes, iv);

      return utf8.decode(decrypted);
    } catch (e) {
      throw FormatException('Failed to decrypt string: $e');
    }
  }

  /// Derive key bytes from string
  static Uint8List _deriveKey(String key) {
    final keyBytes = utf8.encode(key);
    final derived = Uint8List(32);

    // Simple key derivation (use PBKDF2 in production)
    for (var i = 0; i < 32; i++) {
      derived[i] = keyBytes[i % keyBytes.length] ^ (i * 17);
    }

    return derived;
  }

  /// XOR-based encryption
  static Uint8List _xorEncrypt(
    List<int> data,
    Uint8List key,
    Uint8List iv,
  ) {
    final result = Uint8List(data.length);
    var keyStream = Uint8List.fromList(iv);

    for (var i = 0; i < data.length; i++) {
      // Update key stream every 16 bytes
      if (i > 0 && i % 16 == 0) {
        keyStream = _updateKeyStream(keyStream, key);
      }

      result[i] = data[i] ^ keyStream[i % 16] ^ key[i % key.length];
    }

    return result;
  }

  /// Update key stream for next block
  static Uint8List _updateKeyStream(Uint8List current, Uint8List key) {
    final next = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      next[i] = current[i] ^ key[i % key.length] ^ (i + 1);
    }
    return next;
  }
}

/// Obfuscated string that decrypts on first access
/// 
/// Usage:
/// ```dart
/// final apiKey = ObfuscatedString(
///   'encrypted_base64_value',
///   () => _getDecryptionKey(),
/// );
/// 
/// // Later, when needed:
/// final value = apiKey.value; // Decrypts on first access
/// ```
final class ObfuscatedString {
  final String _encrypted;
  final String Function() _keyProvider;
  String? _cached;

  ObfuscatedString(this._encrypted, this._keyProvider);

  /// Get decrypted value (cached after first access)
  String get value {
    _cached ??= EncryptedString.decode(_encrypted, _keyProvider());
    return _cached!;
  }

  /// Clear cached value from memory
  void clear() {
    _cached = null;
  }

  @override
  String toString() => '[OBFUSCATED]';
}

/// Secure string that clears itself after use
/// 
/// Usage:
/// ```dart
/// final password = SecureString('sensitive_data');
/// 
/// // Use it
/// api.authenticate(password.value);
/// 
/// // Clear when done
/// password.clear();
/// ```
final class SecureString {
  List<int>? _data;

  SecureString(String value) {
    _data = utf8.encode(value);
  }

  /// Get the string value
  String get value {
    if (_data == null) {
      throw StateError('SecureString has been cleared');
    }
    return utf8.decode(_data!);
  }

  /// Check if string is still available
  bool get isAvailable => _data != null;

  /// Clear the string from memory
  void clear() {
    if (_data != null) {
      // Overwrite with zeros
      for (var i = 0; i < _data!.length; i++) {
        _data![i] = 0;
      }
      _data = null;
    }
  }

  @override
  String toString() => '[SECURE]';
}

/// Build-time string encryptor
/// 
/// Run this to generate encrypted strings for your code:
/// ```dart
/// void main() {
///   final key = 'your-secret-key-here';
///   
///   print(StringEncryptor.generate('your-api-key', key));
///   print(StringEncryptor.generate('your-secret', key));
/// }
/// ```
abstract final class StringEncryptor {
  /// Generate encrypted string for embedding in code
  static String generate(String plaintext, String key) {
    return EncryptedString.encrypt(plaintext, key);
  }

  /// Generate Dart code for encrypted string
  static String generateDartCode(
    String variableName,
    String plaintext,
    String key,
  ) {
    final encrypted = generate(plaintext, key);
    return '''
final $variableName = ObfuscatedString(
  '$encrypted',
  () => _getKey(), // Your key provider
);''';
  }

  /// Verify encryption/decryption works
  static bool verify(String plaintext, String key) {
    final encrypted = generate(plaintext, key);
    final decrypted = EncryptedString.decode(encrypted, key);
    return plaintext == decrypted;
  }
}
