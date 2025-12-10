import 'package:flutter/foundation.dart';

import '../../../app_security.dart';

/// Security threat severity levels
enum ThreatSeverity {
  /// Informational - does not affect security
  low(0),

  /// Warning - potential concern but not blocking
  medium(1),

  /// Significant risk - should warn user
  high(2),

  /// Critical - must block app functionality
  critical(3);

  final int priority;
  const ThreatSeverity(this.priority);

  bool operator >(ThreatSeverity other) => priority > other.priority;
  bool operator >=(ThreatSeverity other) => priority >= other.priority;
  bool operator <(ThreatSeverity other) => priority < other.priority;
  bool operator <=(ThreatSeverity other) => priority <= other.priority;
}

/// Detected security threat
@immutable
final class SecurityThreat {
  /// Unique threat code
  final String code;

  /// Human-readable title
  final String title;

  /// Detailed description
  final String description;

  /// Severity level
  final ThreatSeverity severity;

  /// Whether this threat should block app usage
  final bool isBlocking;

  /// Additional context data
  final Map<String, dynamic> context;

  /// Detection timestamp
  final DateTime detectedAt;

  const SecurityThreat({
    required this.code,
    required this.title,
    required this.description,
    required this.severity,
    this.isBlocking = false,
    this.context = const {},
    required this.detectedAt,
  });

  // Factory constructors for common threats

  factory SecurityThreat.rootDetected({
    List<String> indicators = const [],
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.rootDetected,
      title: 'Root Access Detected',
      description:
          'This device appears to have root access, which could compromise app security.',
      severity: ThreatSeverity.high,
      isBlocking: isBlocking,
      context: {'indicators': indicators},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.jailbreakDetected({
    List<String> indicators = const [],
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.jailbreakDetected,
      title: 'Jailbreak Detected',
      description:
          'This device appears to be jailbroken, which could compromise app security.',
      severity: ThreatSeverity.high,
      isBlocking: isBlocking,
      context: {'indicators': indicators},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.emulatorDetected({bool isBlocking = false}) {
    return SecurityThreat(
      code: ThreatCodes.emulatorDetected,
      title: 'Emulator Detected',
      description: 'This app appears to be running on an emulator.',
      severity: ThreatSeverity.medium,
      isBlocking: isBlocking,
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.simulatorDetected({bool isBlocking = false}) {
    return SecurityThreat(
      code: ThreatCodes.simulatorDetected,
      title: 'Simulator Detected',
      description: 'This app appears to be running on a simulator.',
      severity: ThreatSeverity.medium,
      isBlocking: isBlocking,
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.hookingDetected({
    List<String> frameworks = const [],
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.hookingDetected,
      title: 'Hooking Framework Detected',
      description:
          'A code manipulation framework has been detected, which could compromise app security.',
      severity: ThreatSeverity.critical,
      isBlocking: isBlocking,
      context: {'frameworks': frameworks},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.signatureMismatch({
    String? expected,
    String? actual,
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.signatureMismatch,
      title: 'App Signature Invalid',
      description:
          'The app signature does not match the expected value. The app may have been tampered with.',
      severity: ThreatSeverity.critical,
      isBlocking: isBlocking,
      context: {
        'expected': expected,
        'actual': actual,
      },
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.debugMode({bool isBlocking = false}) {
    return SecurityThreat(
      code: ThreatCodes.debugMode,
      title: 'Debug Mode Enabled',
      description: 'The app is running in debug mode.',
      severity: ThreatSeverity.low,
      isBlocking: isBlocking,
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.attestationFailed({
    String? reason,
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.attestationFailed,
      title: 'Attestation Failed',
      description:
          'Server verification of app integrity failed. ${reason ?? ''}',
      severity: ThreatSeverity.critical,
      isBlocking: isBlocking,
      context: {'reason': reason},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.unofficialInstall({
    InstallSource? source,
    bool isBlocking = false,
  }) {
    return SecurityThreat(
      code: ThreatCodes.unofficialInstall,
      title: 'Unofficial Installation',
      description:
          'This app was not installed from an official app store.',
      severity: ThreatSeverity.medium,
      isBlocking: isBlocking,
      context: {'source': source?.name},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.tamperingDetected({
    String? details,
    bool isBlocking = true,
  }) {
    return SecurityThreat(
      code: ThreatCodes.tamperingDetected,
      title: 'Tampering Detected',
      description:
          'App integrity has been compromised. ${details ?? ''}',
      severity: ThreatSeverity.critical,
      isBlocking: isBlocking,
      context: {'details': details},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.networkError({
    String? message,
    bool isBlocking = false,
  }) {
    return SecurityThreat(
      code: ThreatCodes.networkError,
      title: 'Network Error',
      description:
          'Unable to verify app security due to network issues. ${message ?? ''}',
      severity: ThreatSeverity.medium,
      isBlocking: isBlocking,
      context: {'message': message},
      detectedAt: DateTime.now(),
    );
  }

  factory SecurityThreat.serviceUnavailable({bool isBlocking = false}) {
    return SecurityThreat(
      code: ThreatCodes.serviceUnavailable,
      title: 'Service Unavailable',
      description:
          'Security verification service is not available on this device.',
      severity: ThreatSeverity.low,
      isBlocking: isBlocking,
      detectedAt: DateTime.now(),
    );
  }

  Map<String, dynamic> toMap() {
    return {
      'code': code,
      'title': title,
      'description': description,
      'severity': severity.name,
      'is_blocking': isBlocking,
      'context': context,
      'detected_at': detectedAt.toIso8601String(),
    };
  }

  factory SecurityThreat.fromMap(Map<String, dynamic> map) {
    return SecurityThreat(
      code: map['code'] as String,
      title: map['title'] as String,
      description: map['description'] as String,
      severity: ThreatSeverity.values.firstWhere(
        (s) => s.name == map['severity'],
        orElse: () => ThreatSeverity.medium,
      ),
      isBlocking: map['is_blocking'] as bool? ?? false,
      context: Map<String, dynamic>.from(map['context'] as Map? ?? {}),
      detectedAt: map['detected_at'] != null
          ? DateTime.parse(map['detected_at'] as String)
          : DateTime.now(),
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is SecurityThreat &&
          runtimeType == other.runtimeType &&
          code == other.code;

  @override
  int get hashCode => code.hashCode;

  @override
  String toString() =>
      'SecurityThreat(code: $code, severity: ${severity.name}, blocking: $isBlocking)';
}
