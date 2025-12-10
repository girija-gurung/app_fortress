import 'package:flutter/foundation.dart';

/// Security module configuration
@immutable
final class SecurityConfig {
  /// Base URL for attestation API
  final String apiBaseUrl;

  /// Expected app signatures (SHA-256 fingerprints without colons)
  final List<String> expectedSignatures;

  /// Allow app to run in debug mode
  final bool allowDebugMode;

  /// Allow app to run on emulator/simulator
  final bool allowEmulator;

  /// Strict root/jailbreak detection (blocks on any detection)
  final bool strictRootCheck;

  /// Session token validity duration
  final Duration sessionTimeout;

  /// Cache duration for attestation results
  final Duration attestationCacheDuration;

  /// Maximum retry attempts for attestation
  final int maxRetryAttempts;

  /// Delay between retry attempts
  final Duration retryDelay;

  /// Request timeout
  final Duration requestTimeout;

  /// Enable detailed logging
  final bool enableLogging;

  const SecurityConfig({
    required this.apiBaseUrl,
    this.expectedSignatures = const [],
    this.allowDebugMode = false,
    this.allowEmulator = false,
    this.strictRootCheck = true,
    this.sessionTimeout = const Duration(hours: 1),
    this.attestationCacheDuration = const Duration(minutes: 5),
    this.maxRetryAttempts = 3,
    this.retryDelay = const Duration(seconds: 2),
    this.requestTimeout = const Duration(seconds: 30),
    this.enableLogging = false,
  });

  /// Development configuration - permissive settings
  factory SecurityConfig.development({
    required String apiBaseUrl,
  }) {
    return SecurityConfig(
      apiBaseUrl: apiBaseUrl,
      allowDebugMode: true,
      allowEmulator: true,
      strictRootCheck: false,
      enableLogging: true,
    );
  }

  /// Production configuration - strict security
  factory SecurityConfig.production({
    required String apiBaseUrl,
    required List<String> expectedSignatures,
  }) {
    return SecurityConfig(
      apiBaseUrl: apiBaseUrl,
      expectedSignatures: expectedSignatures,
      allowDebugMode: false,
      allowEmulator: false,
      strictRootCheck: true,
      enableLogging: false,
    );
  }

  SecurityConfig copyWith({
    String? apiBaseUrl,
    List<String>? expectedSignatures,
    bool? allowDebugMode,
    bool? allowEmulator,
    bool? strictRootCheck,
    Duration? sessionTimeout,
    Duration? attestationCacheDuration,
    int? maxRetryAttempts,
    Duration? retryDelay,
    Duration? requestTimeout,
    bool? enableLogging,
  }) {
    return SecurityConfig(
      apiBaseUrl: apiBaseUrl ?? this.apiBaseUrl,
      expectedSignatures: expectedSignatures ?? this.expectedSignatures,
      allowDebugMode: allowDebugMode ?? this.allowDebugMode,
      allowEmulator: allowEmulator ?? this.allowEmulator,
      strictRootCheck: strictRootCheck ?? this.strictRootCheck,
      sessionTimeout: sessionTimeout ?? this.sessionTimeout,
      attestationCacheDuration: attestationCacheDuration ?? this.attestationCacheDuration,
      maxRetryAttempts: maxRetryAttempts ?? this.maxRetryAttempts,
      retryDelay: retryDelay ?? this.retryDelay,
      requestTimeout: requestTimeout ?? this.requestTimeout,
      enableLogging: enableLogging ?? this.enableLogging,
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is SecurityConfig &&
          runtimeType == other.runtimeType &&
          apiBaseUrl == other.apiBaseUrl;

  @override
  int get hashCode => apiBaseUrl.hashCode;
}
