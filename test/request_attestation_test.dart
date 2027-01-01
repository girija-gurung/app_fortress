import 'package:app_fortress/app_fortress.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.app.fortress/security');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late List<MethodCall> calls;

  void answer(Object? Function(MethodCall call) handler) {
    calls = [];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return handler(call);
    });
  }

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  Matcher throwsCode(String code) => throwsA(
        isA<AttestationException>().having((e) => e.code, 'code', code),
      );

  test('requestIntegrityToken sends the hash and returns the token', () async {
    answer((_) => 'token');
    expect(
      await AppFortress.requestIntegrityToken(requestHash: 'hash'),
      'token',
    );
    expect(calls.single.method, 'requestIntegrityToken');
    expect(calls.single.arguments, {'requestHash': 'hash'});
  });

  test('createAppAttestKey returns the key and its attestation', () async {
    answer((_) => {'keyId': 'id', 'attestation': 'proof'});
    final key = await AppFortress.createAppAttestKey(challenge: 'c');
    expect(key.keyId, 'id');
    expect(key.attestation, 'proof');
    expect(calls.single.arguments, {'challenge': 'c'});
  });

  test('signWithAppAttestKey sends the hash as bytes', () async {
    answer((_) => 'assertion');
    final hash = Uint8List.fromList(List.filled(32, 7));
    expect(
      await AppFortress.signWithAppAttestKey(keyId: 'id', clientDataHash: hash),
      'assertion',
    );
    expect(calls.single.arguments, {'keyId': 'id', 'clientDataHash': hash});
  });

  test('keeps the error code, so the app can replace a lost key', () {
    answer((_) => throw PlatformException(code: 'INVALID_KEY'));
    expect(
      AppFortress.signWithAppAttestKey(
        keyId: 'id',
        clientDataHash: Uint8List(32),
      ),
      throwsCode('INVALID_KEY'),
    );
  });

  test('says when the platform does not support it', () {
    messenger.setMockMethodCallHandler(channel, null);
    expect(
      AppFortress.requestIntegrityToken(requestHash: 'h'),
      throwsCode('UNSUPPORTED_PLATFORM'),
    );
    expect(
      AppFortress.prepareIntegrityToken(),
      throwsCode('UNSUPPORTED_PLATFORM'),
    );
  });
}
