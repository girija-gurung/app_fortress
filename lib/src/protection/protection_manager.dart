import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../core/config.dart';
import '../core/logger.dart';
import 'anti_debug.dart';
import 'ssl_pinning.dart';
import 'string_encryption.dart';

/// Combined protection configuration
final class ProtectionConfig {
  /// SSL pinning configuration
  final CertificatePinConfig sslPinning;

  /// Enable anti-debugging protection
  final bool enableAntiDebug;

  /// Enable continuous debug monitoring
  final bool enableContinuousMonitoring;

  /// Monitoring interval
  final Duration monitoringInterval;

  /// Callback when debugger is detected
  final void Function()? onDebuggerDetected;

  /// Exit app when debugger detected
  final bool exitOnDebugger;

  const ProtectionConfig({
    required this.sslPinning,
    this.enableAntiDebug = true,
    this.enableContinuousMonitoring = true,
    this.monitoringInterval = const Duration(seconds: 5),
    this.onDebuggerDetected,
    this.exitOnDebugger = false,
  });

  /// Development configuration - minimal protection
  factory ProtectionConfig.development() {
    return ProtectionConfig(
      sslPinning: CertificatePinConfig.development(),
      enableAntiDebug: false,
      enableContinuousMonitoring: false,
    );
  }

  /// Production configuration - full protection
  factory ProtectionConfig.production({
    required Map<String, List<String>> sslPins,
    void Function()? onDebuggerDetected,
    bool exitOnDebugger = true,
  }) {
    return ProtectionConfig(
      sslPinning: CertificatePinConfig.production(pins: sslPins),
      enableAntiDebug: true,
      enableContinuousMonitoring: true,
      onDebuggerDetected: onDebuggerDetected,
      exitOnDebugger: exitOnDebugger,
    );
  }
}

/// Unified protection manager
/// 
/// Combines:
/// - SSL Pinning
/// - Anti-debugging
/// - String encryption
/// 
/// Usage:
/// ```dart
/// final protection = ProtectionManager(
///   config: ProtectionConfig.production(
///     sslPins: {
///       'api.example.com': ['sha256/AAAA...', 'sha256/BBBB...'],
///     },
///   ),
/// );
/// 
/// await protection.initialize();
/// 
/// // Get pinned HTTP client
/// final client = protection.httpClient;
/// 
/// // Decrypt sensitive strings
/// final apiKey = protection.decryptString(encryptedApiKey);
/// ```
final class ProtectionManager {
  final ProtectionConfig _config;

  late final PinnedHttpClient _pinnedClient;
  late final AntiDebugProtection _antiDebug;

  bool _initialized = false;
  bool _debuggerDetected = false;

  ProtectionManager({required ProtectionConfig config}) : _config = config;

  /// Initialize all protection mechanisms
  Future<void> initialize() async {
    if (_initialized) return;

    securityLog.info('Initializing protection manager');

    // Initialize SSL pinning
    _pinnedClient = PinnedHttpClient(config: _config.sslPinning);

    // Initialize anti-debug
    _antiDebug = AntiDebugProtection();

    if (_config.enableAntiDebug) {
      // Run initial debug check
      final debugResult = await _antiDebug.runFullCheck();
      _debuggerDetected = debugResult.isDebugged;

      if (_debuggerDetected) {
        securityLog.warning('Debugger detected during initialization');
        _handleDebuggerDetected();
      }

      // Start continuous monitoring
      if (_config.enableContinuousMonitoring && !_debuggerDetected) {
        _antiDebug.startContinuousMonitoring(
          interval: _config.monitoringInterval,
          onDebugDetected: _handleDebuggerDetected,
        );
      }
    }

    _initialized = true;
    securityLog.info('Protection manager initialized');
  }

  /// Get HTTP client with SSL pinning
  http.Client get httpClient {
    _ensureInitialized();
    return _pinnedClient.client;
  }

  /// Get pinned HTTP client wrapper
  PinnedHttpClient get pinnedClient {
    _ensureInitialized();
    return _pinnedClient;
  }

  /// Check if debugger was detected
  bool get isDebuggerDetected => _debuggerDetected;

  /// Run anti-debug check manually
  Future<DebugCheckResult> checkDebugger() async {
    return _antiDebug.runFullCheck();
  }

  /// Decrypt an encrypted string
  String decryptString(String encrypted, String key) {
    return EncryptedString.decode(encrypted, key);
  }

  /// Create an obfuscated string
  ObfuscatedString createObfuscatedString(
    String encrypted,
    String Function() keyProvider,
  ) {
    return ObfuscatedString(encrypted, keyProvider);
  }

  /// Create a secure string that can be cleared
  SecureString createSecureString(String value) {
    return SecureString(value);
  }

  /// Handle debugger detection
  void _handleDebuggerDetected() {
    _debuggerDetected = true;
    securityLog.error('Debugger detected!');

    _config.onDebuggerDetected?.call();

    if (_config.exitOnDebugger) {
      securityLog.error('Exiting app due to debugger detection');
      // This will crash the app - intentional for security
      throw StateError('Security violation detected');
    }
  }

  void _ensureInitialized() {
    if (!_initialized) {
      throw StateError('ProtectionManager not initialized. Call initialize() first.');
    }
  }

  /// Dispose resources
  void dispose() {
    _antiDebug.dispose();
    _pinnedClient.close();
    securityLog.info('Protection manager disposed');
  }
}

/// Extension for integration with SecurityService
extension ProtectionManagerExtension on ProtectionManager {
  /// Create authenticated request with pinning and attestation token
  Future<http.Response> secureGet(
    Uri url, {
    Map<String, String>? headers,
    String? attestationToken,
  }) {
    final allHeaders = <String, String>{
      ...?headers,
      if (attestationToken != null) 'X-Attestation-Token': attestationToken,
    };
    return pinnedClient.get(url, headers: allHeaders);
  }

  Future<http.Response> securePost(
    Uri url, {
    Map<String, String>? headers,
    Object? body,
    String? attestationToken,
  }) {
    final allHeaders = <String, String>{
      ...?headers,
      if (attestationToken != null) 'X-Attestation-Token': attestationToken,
    };
    return pinnedClient.post(url, headers: allHeaders, body: body);
  }
}
