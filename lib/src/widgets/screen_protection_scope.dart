import 'package:flutter/widgets.dart';

import '../app_fortress.dart';

/// Enables screen protection while [child] is mounted.
///
/// Use this for page-specific protection.
class ScreenProtectionScope extends StatefulWidget {
  final Widget child;

  /// If true, disable protection automatically on dispose.
  final bool disableOnDispose;

  const ScreenProtectionScope({
    super.key,
    required this.child,
    this.disableOnDispose = true,
  });

  @override
  State<ScreenProtectionScope> createState() => _ScreenProtectionScopeState();
}

class _ScreenProtectionScopeState extends State<ScreenProtectionScope> {
  @override
  void initState() {
    super.initState();
    // Fire-and-forget; protection state is owned by platform.
    AppFortress.enableScreenProtection();
  }

  @override
  void dispose() {
    if (widget.disableOnDispose) {
      AppFortress.disableScreenProtection();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
