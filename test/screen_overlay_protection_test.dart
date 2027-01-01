import 'package:app_fortress/app_fortress.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const channel = MethodChannel('com.app.fortress/security');
  final messenger =
      TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger;

  late bool protected;
  late List<String> services;
  late List<Map<String, Object>> threats;

  setUp(() {
    protected = false;
    services = [];
    threats = [];
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'enableScreenProtection':
          return protected = true;
        case 'disableScreenProtection':
          protected = false;
          return true;
        case 'getUntrustedAccessibilityServices':
          return services;
        case 'runFullSecurityCheck':
          return {'isSecure': true, 'threats': threats, 'timestamp': 0};
        default:
          return false;
      }
    });
  });

  tearDown(() async {
    await AppFortress.disableScreenProtection();
    messenger.setMockMethodCallHandler(channel, null);
  });

  group('ScreenProtectionScope', () {
    const page = ScreenProtectionScope(child: SizedBox());

    testWidgets('protects only while mounted', (tester) async {
      await tester.pumpWidget(page);
      expect(protected, isTrue);
      await tester.pumpWidget(const SizedBox());
      expect(protected, isFalse);
    });

    testWidgets('keeps app-wide protection on when it closes', (tester) async {
      await AppFortress.enableScreenProtection();
      await tester.pumpWidget(page);
      await tester.pumpWidget(const SizedBox());
      expect(protected, isTrue);
    });

    testWidgets('keeps a replacing page protected', (tester) async {
      await tester.pumpWidget(
        const ScreenProtectionScope(key: Key('a'), child: SizedBox()),
      );
      await tester.pumpWidget(
        const ScreenProtectionScope(key: Key('b'), child: SizedBox()),
      );
      expect(protected, isTrue);
      await tester.pumpWidget(const SizedBox());
      expect(protected, isFalse);
    });

    testWidgets('app-wide disable does not expose a mounted page',
        (tester) async {
      await tester.pumpWidget(page);
      expect(await AppFortress.disableScreenProtection(), isFalse);
      expect(protected, isTrue);
      await tester.pumpWidget(const SizedBox());
      expect(protected, isFalse);
    });

    testWidgets('disableOnDispose: false lasts until disabled', (tester) async {
      await tester.pumpWidget(
        const ScreenProtectionScope(disableOnDispose: false, child: SizedBox()),
      );
      await tester.pumpWidget(const SizedBox());
      expect(protected, isTrue);
      expect(await AppFortress.disableScreenProtection(), isTrue);
      expect(protected, isFalse);
    });
  });

  group('untrusted accessibility service', () {
    setUp(() {
      services = ['com.evil.reader'];
      threats = [
        {
          'code': ThreatCodes.untrustedAccessibilityService,
          'severity': 'high',
          'blocking': false,
          'message': '',
        },
      ];
    });

    for (final (name, config, blocks) in [
      ('default', const SecurityConfig(), false),
      ('consumer', SecurityConfig.consumer(expectedSignatures: []), false),
      ('banking', SecurityConfig.banking(expectedSignatures: []), true),
      ('enterprise', SecurityConfig.enterprise(expectedSignatures: []), true),
    ]) {
      test('$name config ${blocks ? 'blocks' : 'only reports'}', () async {
        await AppFortress.configure(config: config);
        for (final status in [
          await AppFortress.quickSecurityCheck(),
          await AppFortress.runSecurityCheck(),
        ]) {
          expect(
            status.threats.single.code,
            ThreatCodes.untrustedAccessibilityService,
          );
          expect(status.isSecure, !blocks);
        }
      });
    }
  });

  test('getUntrustedAccessibilityServices returns package names', () async {
    services = ['com.evil.reader'];
    expect(
      await AppFortress.getUntrustedAccessibilityServices(),
      ['com.evil.reader'],
    );
  });
}
