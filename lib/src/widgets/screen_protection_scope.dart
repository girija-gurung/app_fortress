import 'package:flutter/widgets.dart';

import '../protection/screen_protection.dart';

/// Enables screen protection while [child] is mounted.
///
/// Use this for page-specific protection. Protection stays on while another
/// scope is mounted or `AppFortress.enableScreenProtection()` is in effect.
class ScreenProtectionScope extends StatefulWidget {
  final Widget child;

  /// If true, disable protection automatically on dispose. If false, it stays on
  /// until `AppFortress.disableScreenProtection()` is called.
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
    ScreenProtection.addScope();
  }

  @override
  void dispose() {
    ScreenProtection.removeScope(keepProtection: !widget.disableOnDispose);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
