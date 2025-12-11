import 'dart:async';

import 'app_fortress_platform_interface.dart';
import 'models/attestation_result.dart';
import 'models/device_security_info.dart';
import 'models/security_config.dart';
import 'models/security_status.dart';

/// Main entry point for App Fortress security features
///
/// Example:
/// ```dart
/// // Configure (call once at app start)
/// await AppFortress.configure(cloudProjectNumber: 123456789);
///
/// // Check security
/// final status = await AppFortress.runSecurityCheck();
/// if (!status.isSecure) {
///   // Handle security threat
/// }
///
/// // Get attestation token for server verification
/// final attestation = await AppFortress.requestAttestation(nonce: 'server-nonce');
/// ```
class AppFortress {
  AppFortress._();

  static AppFortressPlatform get _platform => AppFortressPlatform.instance;

  /// Configure the plugin with your settings
  ///
  /// [cloudProjectNumber] - Google Cloud project number for Play Integrity (Android)
  /// [config] - Additional security configuration
  static Future<bool> configure({
    int? cloudProjectNumber,
    SecurityConfig? config,
  }) {
    return _platform.configure(
      cloudProjectNumber: cloudProjectNumber,
      config: config,
    );
  }

  /// Get platform version string
  static Future<String?> getPlatformVersion() {
    return _platform.getPlatformVersion();
  }

  /// Request attestation token from platform
  ///
  /// [nonce] - Server-generated nonce for replay protection
  /// Returns attestation token to send to your server for verification
  static Future<AttestationResult> requestAttestation({
    required String nonce,
  }) {
    return _platform.requestAttestation(nonce: nonce);
  }

  /// Get comprehensive device security information
  static Future<DeviceSecurityInfo> getDeviceSecurityInfo() {
    return _platform.getDeviceSecurityInfo();
  }

  /// Check if device is rooted (Android) or jailbroken (iOS)
  static Future<bool> isRooted() {
    return _platform.isRooted();
  }

  /// Check if running on emulator (Android) or simulator (iOS)
  static Future<bool> isEmulator() {
    return _platform.isEmulator();
  }

  /// Check if a debugger is attached
  static Future<bool> isDebuggerAttached() {
    return _platform.isDebuggerAttached();
  }

  /// Check if hooking framework (Frida, Xposed, etc.) is detected
  static Future<bool> isHookingDetected() {
    return _platform.isHookingDetected();
  }

  /// Verify app signature against expected values
  ///
  /// [expectedSignatures] - List of SHA-256 fingerprints (without colons)
  static Future<bool> verifySignature({
    required List<String> expectedSignatures,
  }) {
    return _platform.verifySignature(expectedSignatures: expectedSignatures);
  }

  /// Run comprehensive security check
  ///
  /// Returns [SecurityStatus] with overall security level and detected threats
  static Future<SecurityStatus> runSecurityCheck() {
    return _platform.runSecurityCheck();
  }

  /// Quick security check (faster, less comprehensive)
  ///
  /// Checks root, emulator, debugger, and hooking only
  static Future<SecurityStatus> quickSecurityCheck() async {
    final results = await Future.wait([
      isRooted(),
      isEmulator(),
      isDebuggerAttached(),
      isHookingDetected(),
    ]);

    final threats = <SecurityThreatData>[];

    if (results[0]) {
      threats.add(const SecurityThreatData(
        code: 'ROOT_DETECTED',
        severity: ThreatSeverity.high,
        isBlocking: true,
      ));
    }
    if (results[1]) {
      threats.add(const SecurityThreatData(
        code: 'EMULATOR_DETECTED',
        severity: ThreatSeverity.medium,
        isBlocking: false,
      ));
    }
    if (results[2]) {
      threats.add(const SecurityThreatData(
        code: 'DEBUGGER_DETECTED',
        severity: ThreatSeverity.critical,
        isBlocking: true,
      ));
    }
    if (results[3]) {
      threats.add(const SecurityThreatData(
        code: 'HOOKING_DETECTED',
        severity: ThreatSeverity.critical,
        isBlocking: true,
      ));
    }

    return SecurityStatus(
      isSecure: !threats.any((t) => t.isBlocking),
      threats: threats,
      timestamp: DateTime.now(),
    );
  }
}

/// Threat severity levels
enum ThreatSeverity {
  low,
  medium,
  high,
  critical,
}

/// Basic threat data for quick checks
class SecurityThreatData {
  final String code;
  final ThreatSeverity severity;
  final bool isBlocking;

  const SecurityThreatData({
    required this.code,
    required this.severity,
    required this.isBlocking,
  });
}
