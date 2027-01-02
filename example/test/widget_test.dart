import 'package:app_fortress_example/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const channel = MethodChannel('com.app.fortress/security');

  void mockSecurityCheck(Map<String, Object> status) {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      return switch (call.method) {
        'runFullSecurityCheck' => status,
        'getDeviceSecurityInfo' => <String, Object>{'platform': 'test'},
        _ => null,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }

  testWidgets('opens the dashboard when the security check passes',
      (tester) async {
    mockSecurityCheck({'isSecure': true, 'threats': <Object>[]});

    await tester.pumpWidget(const MyApp());
    await tester.pumpAndSettle();

    expect(find.text('SECURE'), findsOneWidget);
    expect(find.text('Security Checks'), findsOneWidget);
  });

  testWidgets('hides the dashboard when a threat blocks the app',
      (tester) async {
    mockSecurityCheck({
      'isSecure': false,
      'threats': [
        {
          'code': 'ROOT_DETECTED',
          'message': 'Device is rooted',
          'severity': 'critical',
          'isBlocking': true,
        },
      ],
    });

    await tester.pumpWidget(const MyApp());
    await tester.pumpAndSettle();

    expect(find.text('Device is rooted'), findsWidgets);
    expect(find.text('Security Checks'), findsNothing);
  });
}
