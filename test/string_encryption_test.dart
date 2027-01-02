import 'dart:convert';

import 'package:app_fortress/app_fortress.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const key = 'a-test-key';

  group('EncryptedString', () {
    for (final (name, text) in [
      ('empty', ''),
      ('one block', '0123456789abcdef'),
      ('several blocks', 'sk_live_' * 20),
      ('unicode', 'नेपाल 🏰 café'),
    ]) {
      test('round-trips $name text', () {
        final encrypted = EncryptedString.encrypt(text, key);
        expect(EncryptedString.decode(encrypted, key), text);
      });
    }

    test('does not contain the text, and differs on every call', () {
      const secret = 'my-api-key-value';
      final a = EncryptedString.encrypt(secret, key);
      expect(a, isNot(contains(secret)));
      expect(a, isNot(EncryptedString.encrypt(secret, key)));
    });

    test('rejects a wrong key', () {
      final encrypted = EncryptedString.encrypt('secret', key);
      expect(
        () => EncryptedString.decode(encrypted, 'another-key'),
        throwsFormatException,
      );
    });

    test('rejects text with any byte altered', () {
      final bytes = base64.decode(
        EncryptedString.encrypt('secret', key).substring('v2.'.length),
      );
      for (var i = 0; i < bytes.length; i++) {
        final altered = [...bytes]..[i] ^= 1;
        expect(
          () => EncryptedString.decode('v2.${base64.encode(altered)}', key),
          throwsFormatException,
        );
      }
    });

    test('known text does not reveal the key stream of another message', () {
      List<int> stream(String text) {
        final data = base64.decode(
          EncryptedString.encrypt(text, key).substring('v2.'.length),
        );
        final plain = utf8.encode(text);
        return [for (var i = 0; i < plain.length; i++) data[16 + i] ^ plain[i]];
      }

      expect(stream('0' * 32), isNot(stream('0' * 32)));
      final long = stream('0' * 64);
      expect(long.sublist(0, 32), isNot(long.sublist(32)));
    });

    test('still decrypts text from 1.0.4', () {
      expect(
        EncryptedString.decode(
          'LyTUZ8Gsg/pI9Lp5yqxvvSN55lTW77HGlDpBwUY0Aqn94PZuqKftfzOqgS/m/AdlKnngXZM=',
          key,
        ),
        'made by 1.0.4 🏰 and still readable',
      );
    });

    test('rejects an empty key', () {
      expect(() => EncryptedString.encrypt('x', ''), throwsArgumentError);
      expect(() => EncryptedString.decode('x', ''), throwsArgumentError);
    });

    test('rejects malformed input', () {
      expect(() => EncryptedString.decode('%%%', key), throwsFormatException);
      expect(() => EncryptedString.decode('AAAA', key), throwsFormatException);
      expect(() => EncryptedString.decode('v2.%%', key), throwsFormatException);
      expect(
        () => EncryptedString.decode('v2.AAAA', key),
        throwsFormatException,
      );
    });
  });

  test('ObfuscatedString decrypts once and hides itself', () {
    var calls = 0;
    final s = ObfuscatedString(EncryptedString.encrypt('secret', key), () {
      calls++;
      return key;
    });
    expect([s.value, s.value], ['secret', 'secret']);
    expect(calls, 1);
    expect('$s', isNot(contains('secret')));
    s.clear();
    expect(s.value, 'secret');
    expect(calls, 2);
  });

  test('SecureString is unusable after clear', () {
    final s = SecureString('secret');
    expect(s.value, 'secret');
    expect('$s', isNot(contains('secret')));
    s.clear();
    expect(s.isAvailable, isFalse);
    expect(() => s.value, throwsStateError);
  });
}
