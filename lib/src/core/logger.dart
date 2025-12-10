import 'dart:developer' as developer;

import 'package:flutter/foundation.dart';

/// Log levels
enum LogLevel {
  debug(0),
  info(1),
  warning(2),
  error(3),
  none(4);

  final int priority;
  const LogLevel(this.priority);
}

/// Security module logger
final class SecurityLogger {
  static SecurityLogger? _instance;
  static SecurityLogger get instance => _instance ??= SecurityLogger._();

  SecurityLogger._();

  bool _enabled = false;
  LogLevel _minLevel = LogLevel.info;

  /// Configure logger
  void configure({
    required bool enabled,
    LogLevel minLevel = LogLevel.info,
  }) {
    _enabled = enabled;
    _minLevel = minLevel;
  }

  void debug(String message, [Object? error, StackTrace? stackTrace]) {
    _log(LogLevel.debug, message, error, stackTrace);
  }

  void info(String message, [Object? error, StackTrace? stackTrace]) {
    _log(LogLevel.info, message, error, stackTrace);
  }

  void warning(String message, [Object? error, StackTrace? stackTrace]) {
    _log(LogLevel.warning, message, error, stackTrace);
  }

  void error(String message, [Object? error, StackTrace? stackTrace]) {
    _log(LogLevel.error, message, error, stackTrace);
  }

  void _log(
    LogLevel level,
    String message,
    Object? error,
    StackTrace? stackTrace,
  ) {
    if (!_enabled || level.priority < _minLevel.priority) return;

    final prefix = '[Security][${level.name.toUpperCase()}]';
    final fullMessage = '$prefix $message';

    if (kDebugMode) {
      developer.log(
        fullMessage,
        name: 'AppSecurity',
        error: error,
        stackTrace: stackTrace,
        level: _levelToDevLevel(level),
      );
    }

    // In release mode, you might want to send to crash reporting
    // Example: FirebaseCrashlytics.instance.log(fullMessage);
  }

  int _levelToDevLevel(LogLevel level) {
    return switch (level) {
      LogLevel.debug => 500,
      LogLevel.info => 800,
      LogLevel.warning => 900,
      LogLevel.error => 1000,
      LogLevel.none => 0,
    };
  }
}

/// Convenience accessor
SecurityLogger get securityLog => SecurityLogger.instance;
