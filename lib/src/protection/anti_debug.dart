import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../core/logger.dart';

/// Anti-debugging protection
/// 
/// Detects various debugging techniques:
/// - Debugger attachment
/// - Timing-based detection
/// - Process tracing
/// - Debug flags
final class AntiDebugProtection {
  static const _channel = MethodChannel('com.app.security/antidebug');

  Timer? _continuousCheckTimer;
  final List<void Function()> _onDebugDetectedCallbacks = [];

  /// Check if debugger is attached (one-time check)
  Future<bool> isDebuggerAttached() async {
    // Flutter debug mode check
    if (kDebugMode) {
      return true;
    }

    // Platform-specific check
    try {
      final result = await _channel.invokeMethod<bool>('isDebuggerAttached');
      return result ?? false;
    } on MissingPluginException {
      // Fallback to Dart-level checks
      return _dartLevelDebugCheck();
    } catch (e) {
      securityLog.warning('Debug check failed', e);
      return false;
    }
  }

  /// Check if app is running in debug mode
  Future<bool> isDebugBuild() async {
    try {
      final result = await _channel.invokeMethod<bool>('isDebugBuild');
      return result ?? kDebugMode;
    } on MissingPluginException {
      return kDebugMode;
    } catch (e) {
      return kDebugMode;
    }
  }

  /// Timing-based debug detection
  /// Debuggers slow down execution, detect abnormal timing
  Future<bool> detectTimingAnomaly() async {
    const iterations = 1000;
    const maxExpectedMs = 50; // Normal execution should be < 50ms

    final stopwatch = Stopwatch()..start();

    // Simple computation that debuggers slow down
    var sum = 0;
    for (var i = 0; i < iterations; i++) {
      sum += i * i;
    }

    stopwatch.stop();

    final elapsed = stopwatch.elapsedMilliseconds;
    final isAnomaly = elapsed > maxExpectedMs;

    if (isAnomaly) {
      securityLog.warning('Timing anomaly detected: ${elapsed}ms');
    }

    return isAnomaly;
  }

  /// Start continuous debug monitoring
  void startContinuousMonitoring({
    Duration interval = const Duration(seconds: 5),
    required void Function() onDebugDetected,
  }) {
    _onDebugDetectedCallbacks.add(onDebugDetected);

    _continuousCheckTimer?.cancel();
    _continuousCheckTimer = Timer.periodic(interval, (_) async {
      final isDebugging = await isDebuggerAttached();
      if (isDebugging) {
        for (final callback in _onDebugDetectedCallbacks) {
          callback();
        }
      }
    });

    securityLog.info('Started continuous debug monitoring');
  }

  /// Stop continuous monitoring
  void stopContinuousMonitoring() {
    _continuousCheckTimer?.cancel();
    _continuousCheckTimer = null;
    _onDebugDetectedCallbacks.clear();
    securityLog.info('Stopped continuous debug monitoring');
  }

  /// Dart-level debug detection (fallback)
  bool _dartLevelDebugCheck() {
    // Check assert statements (only execute in debug mode)
    var isDebug = false;
    assert(() {
      isDebug = true;
      return true;
    }());

    return isDebug;
  }

  /// Run comprehensive debug check
  Future<DebugCheckResult> runFullCheck() async {
    final results = <String, bool>{};

    results['debugger_attached'] = await isDebuggerAttached();
    results['debug_build'] = await isDebugBuild();
    results['timing_anomaly'] = await detectTimingAnomaly();
    results['flutter_debug_mode'] = kDebugMode;

    final isDebugged = results.values.any((v) => v);

    return DebugCheckResult(
      isDebugged: isDebugged,
      checks: results,
    );
  }

  /// Dispose resources
  void dispose() {
    stopContinuousMonitoring();
  }
}

/// Result of debug detection
final class DebugCheckResult {
  final bool isDebugged;
  final Map<String, bool> checks;

  const DebugCheckResult({
    required this.isDebugged,
    required this.checks,
  });

  List<String> get detectedMethods =>
      checks.entries.where((e) => e.value).map((e) => e.key).toList();

  @override
  String toString() =>
      'DebugCheckResult(isDebugged: $isDebugged, methods: $detectedMethods)';
}
