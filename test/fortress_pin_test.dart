import 'package:app_fortress/src/pin/fortress_pin.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('app_fortress/pin');
  final calls = <MethodCall>[];

  setUp(() {
    calls.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          calls.add(call);
          switch (call.method) {
            case 'encryptSet':
              return {
                'wrappedTransportKeyBase64': 'd3JhcA==',
                'pinBlockBase64': 'YmxvY2s=',
              };
            case 'fieldsMatch':
              return true;
          }
          return null;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  test('view types are the ones the plugin registers', () {
    expect(FortressPinViews.keypad, 'app_fortress/pin_keypad');
    expect(FortressPinViews.digits, 'app_fortress/pin_digits');
    expect(FortressPinViews.reveal, 'app_fortress/pin_reveal');
  });

  test('createCapture sends only ids and settings', () async {
    await FortressPin.createCapture('pin-1', 4, true);
    expect(calls.single.method, 'createCapture');
    expect(calls.single.arguments, {
      'capture': 'pin-1',
      'pinLength': 4,
      'strictDeviceIntegrity': true,
    });
  });

  test('encryptSet returns ciphertext only', () async {
    final enc = await FortressPin.encryptNewPin(
      'encryptSet',
      'pin-1',
      'new',
      'confirm',
      'cnNh',
    );
    expect(
      enc.keys,
      unorderedEquals(['wrappedTransportKeyBase64', 'pinBlockBase64']),
    );
    expect(calls.single.arguments, {
      'capture': 'pin-1',
      'newField': 'new',
      'confirmField': 'confirm',
      'rsaPublicKey': 'cnNh',
    });
  });

  test('fieldsMatch is a yes/no answer', () async {
    expect(await FortressPin.fieldsMatch('pin-1', 'new', 'confirm'), isTrue);
  });

  test('ids are unique', () {
    expect(FortressPin.newId('pin'), isNot(FortressPin.newId('pin')));
  });
}
