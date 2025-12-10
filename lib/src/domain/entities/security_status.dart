import 'package:flutter/foundation.dart';

import 'attestation.dart';
import 'device_info.dart';
import 'threat.dart';

/// Overall security level
enum SecurityLevel {
  /// All checks passed, server-verified
  trusted(0),

  /// Minor warnings but acceptable
  cautious(1),

  /// Significant concerns detected
  suspicious(2),

  /// App integrity compromised
  compromised(3),

  /// Unable to determine security status
  unknown(4);

  final int priority;
  const SecurityLevel(this.priority);

  bool get isAcceptable => this == trusted || this == cautious;
  bool get shouldWarn => this == suspicious;
  bool get shouldBlock => this == compromised;
}

/// Complete security assessment status
@immutable
final class SecurityStatus {
  /// Overall security level
  final SecurityLevel level;

  /// List of detected threats
  final List<SecurityThreat> threats;

  /// Device security information
  final DeviceSecurityInfo? deviceInfo;

  /// Verification result from server
  final VerificationResult? verificationResult;

  /// Active session token
  final String? sessionToken;

  /// Session expiry time
  final DateTime? sessionExpiresAt;

  /// Assessment timestamp
  final DateTime timestamp;

  /// Whether assessment was from cache
  final bool fromCache;

  const SecurityStatus({
    required this.level,
    this.threats = const [],
    this.deviceInfo,
    this.verificationResult,
    this.sessionToken,
    this.sessionExpiresAt,
    required this.timestamp,
    this.fromCache = false,
  });

  /// Create trusted status with no threats
  factory SecurityStatus.trusted({
    DeviceSecurityInfo? deviceInfo,
    VerificationResult? verificationResult,
    String? sessionToken,
    DateTime? sessionExpiresAt,
  }) {
    return SecurityStatus(
      level: SecurityLevel.trusted,
      threats: const [],
      deviceInfo: deviceInfo,
      verificationResult: verificationResult,
      sessionToken: sessionToken,
      sessionExpiresAt: sessionExpiresAt,
      timestamp: DateTime.now(),
    );
  }

  /// Create unknown status (initial/error state)
  factory SecurityStatus.unknown({String? reason}) {
    return SecurityStatus(
      level: SecurityLevel.unknown,
      threats: reason != null
          ? [
              SecurityThreat(
                code: 'UNKNOWN',
                title: 'Unable to Verify',
                description: reason,
                severity: ThreatSeverity.low,
                detectedAt: DateTime.now(),
              )
            ]
          : const [],
      timestamp: DateTime.now(),
    );
  }

  /// Determine level from threats
  factory SecurityStatus.fromThreats({
    required List<SecurityThreat> threats,
    DeviceSecurityInfo? deviceInfo,
    VerificationResult? verificationResult,
    String? sessionToken,
    DateTime? sessionExpiresAt,
  }) {
    final level = _calculateLevel(threats, verificationResult);
    return SecurityStatus(
      level: level,
      threats: threats,
      deviceInfo: deviceInfo,
      verificationResult: verificationResult,
      sessionToken: sessionToken,
      sessionExpiresAt: sessionExpiresAt,
      timestamp: DateTime.now(),
    );
  }

  static SecurityLevel _calculateLevel(
    List<SecurityThreat> threats,
    VerificationResult? verificationResult,
  ) {
    if (threats.isEmpty && verificationResult?.isValid == true) {
      return SecurityLevel.trusted;
    }

    final hasBlocking = threats.any((t) => t.isBlocking);
    if (hasBlocking) {
      return SecurityLevel.compromised;
    }

    final maxSeverity = threats.fold<ThreatSeverity>(
      ThreatSeverity.low,
      (max, threat) => threat.severity > max ? threat.severity : max,
    );

    return switch (maxSeverity) {
      ThreatSeverity.critical => SecurityLevel.compromised,
      ThreatSeverity.high => SecurityLevel.suspicious,
      ThreatSeverity.medium => SecurityLevel.cautious,
      ThreatSeverity.low => SecurityLevel.trusted,
    };
  }

  /// Whether app should be blocked from running
  bool get shouldBlockApp =>
      level == SecurityLevel.compromised ||
      threats.any((t) => t.isBlocking);

  /// Whether a warning should be shown
  bool get shouldShowWarning =>
      level == SecurityLevel.suspicious ||
      threats.any((t) => t.severity >= ThreatSeverity.high && !t.isBlocking);

  /// Whether there's a valid session
  bool get hasValidSession =>
      sessionToken != null &&
      sessionExpiresAt != null &&
      sessionExpiresAt!.isAfter(DateTime.now());

  /// Get threats by severity
  List<SecurityThreat> threatsBySeverity(ThreatSeverity severity) =>
      threats.where((t) => t.severity == severity).toList();

  /// Get blocking threats only
  List<SecurityThreat> get blockingThreats =>
      threats.where((t) => t.isBlocking).toList();

  /// Get highest severity threat
  SecurityThreat? get highestSeverityThreat {
    if (threats.isEmpty) return null;
    return threats.reduce((a, b) => a.severity > b.severity ? a : b);
  }

  /// Get remaining session time
  Duration? get remainingSessionTime {
    if (sessionExpiresAt == null) return null;
    final remaining = sessionExpiresAt!.difference(DateTime.now());
    return remaining.isNegative ? Duration.zero : remaining;
  }

  SecurityStatus copyWith({
    SecurityLevel? level,
    List<SecurityThreat>? threats,
    DeviceSecurityInfo? deviceInfo,
    VerificationResult? verificationResult,
    String? sessionToken,
    DateTime? sessionExpiresAt,
    DateTime? timestamp,
    bool? fromCache,
  }) {
    return SecurityStatus(
      level: level ?? this.level,
      threats: threats ?? this.threats,
      deviceInfo: deviceInfo ?? this.deviceInfo,
      verificationResult: verificationResult ?? this.verificationResult,
      sessionToken: sessionToken ?? this.sessionToken,
      sessionExpiresAt: sessionExpiresAt ?? this.sessionExpiresAt,
      timestamp: timestamp ?? this.timestamp,
      fromCache: fromCache ?? this.fromCache,
    );
  }

  Map<String, dynamic> toMap() {
    return {
      'level': level.name,
      'threats': threats.map((t) => t.toMap()).toList(),
      'device_info': deviceInfo?.toMap(),
      'session_token': sessionToken,
      'session_expires_at': sessionExpiresAt?.toIso8601String(),
      'timestamp': timestamp.toIso8601String(),
      'from_cache': fromCache,
    };
  }

  @override
  String toString() => 'SecurityStatus('
      'level: ${level.name}, '
      'threats: ${threats.length}, '
      'hasSession: $hasValidSession'
      ')';
}
