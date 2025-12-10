import 'package:flutter/material.dart';

import '../../core/config.dart';
import '../../domain/entities/security_status.dart';
import '../../domain/entities/threat.dart';
import '../security_service.dart';

/// Widget that gates app access based on security verification
/// 
/// Wraps your app and performs security checks before showing content.
/// 
/// Example:
/// ```dart
/// void main() {
///   runApp(
///     SecurityGate(
///       config: SecurityConfig.production(...),
///       child: MyApp(),
///     ),
///   );
/// }
/// ```
class SecurityGate extends StatefulWidget {
  /// Security configuration
  final SecurityConfig config;

  /// Child widget to show when security passes
  final Widget child;

  /// Custom loading widget
  final Widget? loadingWidget;

  /// Custom blocked widget builder
  final Widget Function(BuildContext, SecurityStatus)? blockedBuilder;

  /// Custom warning widget builder
  final Widget Function(BuildContext, SecurityStatus, VoidCallback)?
      warningBuilder;

  /// Whether to perform quick check only (faster but less secure)
  final bool quickCheckOnly;

  /// Callback when security status changes
  final void Function(SecurityStatus)? onStatusChanged;

  /// Callback when verification completes
  final void Function(SecurityStatus)? onVerificationComplete;

  const SecurityGate({
    super.key,
    required this.config,
    required this.child,
    this.loadingWidget,
    this.blockedBuilder,
    this.warningBuilder,
    this.quickCheckOnly = false,
    this.onStatusChanged,
    this.onVerificationComplete,
  });

  @override
  State<SecurityGate> createState() => _SecurityGateState();
}

class _SecurityGateState extends State<SecurityGate> {
  late final SecurityService _security;
  SecurityStatus? _status;
  bool _isLoading = true;
  bool _warningDismissed = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _security = SecurityService(config: widget.config);
    _verify();
  }

  Future<void> _verify() async {
    try {
      setState(() {
        _isLoading = true;
        _error = null;
      });

      final status = widget.quickCheckOnly
          ? await _security.quickCheck()
          : await _security.verify();

      if (mounted) {
        setState(() {
          _status = status;
          _isLoading = false;
        });

        widget.onStatusChanged?.call(status);
        widget.onVerificationComplete?.call(status);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e;
          _isLoading = false;
        });
      }
    }
  }

  void _dismissWarning() {
    setState(() {
      _warningDismissed = true;
    });
  }

  void _retry() {
    _warningDismissed = false;
    _verify();
  }

  @override
  void dispose() {
    _security.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return widget.loadingWidget ?? _DefaultLoadingWidget();
    }

    if (_error != null) {
      return _DefaultErrorWidget(
        error: _error!,
        onRetry: _retry,
      );
    }

    final status = _status;
    if (status == null) {
      return _DefaultLoadingWidget();
    }

    if (status.shouldBlockApp) {
      return widget.blockedBuilder?.call(context, status) ??
          _DefaultBlockedWidget(status: status);
    }

    if (status.shouldShowWarning && !_warningDismissed) {
      return widget.warningBuilder?.call(context, status, _dismissWarning) ??
          _DefaultWarningWidget(
            status: status,
            onContinue: _dismissWarning,
          );
    }

    return _SecurityServiceProvider(
      service: _security,
      child: widget.child,
    );
  }
}

/// Provides SecurityService to descendants
class _SecurityServiceProvider extends InheritedWidget {
  final SecurityService service;

  const _SecurityServiceProvider({
    required this.service,
    required super.child,
  });

  static SecurityService? of(BuildContext context) {
    return context
        .dependOnInheritedWidgetOfExactType<_SecurityServiceProvider>()
        ?.service;
  }

  @override
  bool updateShouldNotify(_SecurityServiceProvider oldWidget) {
    return service != oldWidget.service;
  }
}

/// Extension to easily access SecurityService from context
extension SecurityGateExtension on BuildContext {
  /// Get the SecurityService from the nearest SecurityGate
  SecurityService? get security => _SecurityServiceProvider.of(this);
}

// Default widgets

class _DefaultLoadingWidget extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: Scaffold(
        body: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const SizedBox(
                width: 48,
                height: 48,
                child: CircularProgressIndicator(strokeWidth: 3),
              ),
              const SizedBox(height: 24),
              Text(
                'Verifying security...',
                style: TextStyle(
                  fontSize: 16,
                  color: Colors.grey[600],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _DefaultBlockedWidget extends StatelessWidget {
  final SecurityStatus status;

  const _DefaultBlockedWidget({required this.status});

  @override
  Widget build(BuildContext context) {
    final highestThreat = status.highestSeverityThreat;

    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: Scaffold(
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                const Icon(
                  Icons.shield_outlined,
                  size: 80,
                  color: Colors.red,
                ),
                const SizedBox(height: 24),
                const Text(
                  'Security Check Failed',
                  style: TextStyle(
                    fontSize: 24,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  highestThreat?.description ??
                      'This app cannot run on this device due to security concerns.',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 16,
                    color: Colors.grey[600],
                  ),
                ),
                const SizedBox(height: 32),
                if (status.blockingThreats.isNotEmpty) ...[
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: Colors.red[50],
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Detected Issues:',
                          style: TextStyle(
                            fontWeight: FontWeight.bold,
                            color: Colors.red,
                          ),
                        ),
                        const SizedBox(height: 8),
                        ...status.blockingThreats.map(
                          (t) => Padding(
                            padding: const EdgeInsets.only(bottom: 4),
                            child: Row(
                              children: [
                                const Icon(
                                  Icons.error_outline,
                                  size: 16,
                                  color: Colors.red,
                                ),
                                const SizedBox(width: 8),
                                Expanded(child: Text(t.title)),
                              ],
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _DefaultWarningWidget extends StatelessWidget {
  final SecurityStatus status;
  final VoidCallback onContinue;

  const _DefaultWarningWidget({
    required this.status,
    required this.onContinue,
  });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: Scaffold(
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                const Icon(
                  Icons.warning_amber_rounded,
                  size: 80,
                  color: Colors.orange,
                ),
                const SizedBox(height: 24),
                const Text(
                  'Security Warning',
                  style: TextStyle(
                    fontSize: 24,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  'Some security concerns were detected. You may continue, but some features may be limited.',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 16,
                    color: Colors.grey[600],
                  ),
                ),
                const SizedBox(height: 32),
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: Colors.orange[50],
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Warnings:',
                        style: TextStyle(
                          fontWeight: FontWeight.bold,
                          color: Colors.orange,
                        ),
                      ),
                      const SizedBox(height: 8),
                      ...status.threats
                          .where((t) =>
                              t.severity >= ThreatSeverity.medium && !t.isBlocking)
                          .map(
                            (t) => Padding(
                              padding: const EdgeInsets.only(bottom: 4),
                              child: Row(
                                children: [
                                  const Icon(
                                    Icons.warning_outlined,
                                    size: 16,
                                    color: Colors.orange,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(child: Text(t.title)),
                                ],
                              ),
                            ),
                          ),
                    ],
                  ),
                ),
                const SizedBox(height: 32),
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton(
                    onPressed: onContinue,
                    style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(vertical: 16),
                    ),
                    child: const Text('Continue Anyway'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _DefaultErrorWidget extends StatelessWidget {
  final Object error;
  final VoidCallback onRetry;

  const _DefaultErrorWidget({
    required this.error,
    required this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: Scaffold(
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                const Icon(
                  Icons.error_outline,
                  size: 80,
                  color: Colors.grey,
                ),
                const SizedBox(height: 24),
                const Text(
                  'Verification Error',
                  style: TextStyle(
                    fontSize: 24,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  'Unable to verify app security. Please check your connection and try again.',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 16,
                    color: Colors.grey[600],
                  ),
                ),
                const SizedBox(height: 32),
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton(
                    onPressed: onRetry,
                    style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(vertical: 16),
                    ),
                    child: const Text('Retry'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
