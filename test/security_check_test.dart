import 'package:app_fortress/app_fortress.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const channel = MethodChannel('com.app.fortress/security');
  final messenger =
      TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger;

  late List<Map<String, Object>> threats;
  late String signature;

  setUp(() {
    threats = [];
    signature = 'AA';
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'verifySignature':
          if (defaultTargetPlatform == TargetPlatform.iOS) {
            throw PlatformException(code: 'UNSUPPORTED');
          }
          return (call.arguments['expectedSignatures'] as List).contains(
            signature,
          );
        case 'runFullSecurityCheck':
          return {'isSecure': true, 'threats': threats, 'timestamp': 0};
        case 'getUntrustedAccessibilityServices':
          return <String>[];
        default:
          return false;
      }
    });
  });

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  group('expectedSignatures', () {
    Future<List<SecurityStatus>> check(
      TargetPlatform platform,
      List<String> expected,
    ) async {
      debugDefaultTargetPlatformOverride = platform;
      addTearDown(() => debugDefaultTargetPlatformOverride = null);
      await AppFortress.configure(
        config: SecurityConfig.production(expectedSignatures: expected),
      );
      return [
        await AppFortress.runSecurityCheck(),
        await AppFortress.quickSecurityCheck(),
      ];
    }

    test('a re-signed Android app is blocked', () async {
      signature = 'BB';
      for (final status in await check(TargetPlatform.android, ['AA'])) {
        expect(status.threats.single.code, ThreatCodes.signatureMismatch);
        expect(status.threats.single.severity, ThreatSeverity.critical);
        expect(status.shouldBlock, isTrue);
        expect(status.isSecure, isFalse);
      }
    });

    for (final (name, platform, expected) in [
      ('a matching Android app passes', TargetPlatform.android, ['AA']),
      ('nothing is checked without a list', TargetPlatform.android, <String>[]),
      ('iOS is left to App Attest', TargetPlatform.iOS, ['BB']),
    ]) {
      test(name, () async {
        for (final status in await check(platform, expected)) {
          expect(status.threats, isEmpty);
          expect(status.isSecure, isTrue);
        }
      });
    }
  });

  testWidgets('the blocked screen names the threat that blocks', (
    tester,
  ) async {
    threats = [
      {
        'code': ThreatCodes.emulatorDetected,
        'severity': 'medium',
        'message': 'Running on emulator',
      },
      {
        'code': ThreatCodes.adbEnabled,
        'severity': 'high',
        'message': 'USB debugging (ADB) is enabled',
      },
    ];
    await AppFortress.configure(
      config: SecurityConfig.production(expectedSignatures: []),
    );
    await tester.pumpWidget(
      const MaterialApp(home: SecurityGate(child: SizedBox())),
    );
    await tester.pumpAndSettle();

    expect(find.text('Security Check Failed'), findsOneWidget);
    // Once as the headline and once in the list.
    expect(find.text('Running on emulator'), findsNWidgets(2));
    expect(find.text('USB debugging (ADB) is enabled'), findsNothing);
  });
}
