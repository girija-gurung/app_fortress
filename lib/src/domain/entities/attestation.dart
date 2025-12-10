import 'package:flutter/foundation.dart';

/// Platform type
enum Platform {
  android,
  ios,
  unknown;

  static Platform fromString(String value) {
    return switch (value.toLowerCase()) {
      'android' => Platform.android,
      'ios' => Platform.ios,
      _ => Platform.unknown,
    };
  }
}

/// Attestation result from native platform
@immutable
final class AttestationResult {
  /// Platform-specific attestation token
  final String token;

  /// Platform type
  final Platform platform;

  /// Key ID (iOS only)
  final String? keyId;

  /// Timestamp of attestation
  final DateTime timestamp;

  /// Additional metadata
  final Map<String, dynamic> metadata;

  const AttestationResult({
    required this.token,
    required this.platform,
    this.keyId,
    required this.timestamp,
    this.metadata = const {},
  });

  factory AttestationResult.fromMap(Map<String, dynamic> map) {
    return AttestationResult(
      token: map['token'] as String,
      platform: Platform.fromString(map['platform'] as String? ?? ''),
      keyId: map['keyId'] as String?,
      timestamp: map['timestamp'] != null
          ? DateTime.fromMillisecondsSinceEpoch(map['timestamp'] as int)
          : DateTime.now(),
      metadata: Map<String, dynamic>.from(map['metadata'] as Map? ?? {}),
    );
  }

  Map<String, dynamic> toMap() {
    return {
      'token': token,
      'platform': platform.name,
      'keyId': keyId,
      'timestamp': timestamp.millisecondsSinceEpoch,
      'metadata': metadata,
    };
  }

  AttestationResult copyWith({
    String? token,
    Platform? platform,
    String? keyId,
    DateTime? timestamp,
    Map<String, dynamic>? metadata,
  }) {
    return AttestationResult(
      token: token ?? this.token,
      platform: platform ?? this.platform,
      keyId: keyId ?? this.keyId,
      timestamp: timestamp ?? this.timestamp,
      metadata: metadata ?? this.metadata,
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is AttestationResult &&
          runtimeType == other.runtimeType &&
          token == other.token &&
          platform == other.platform;

  @override
  int get hashCode => Object.hash(token, platform);

  @override
  String toString() =>
      'AttestationResult(platform: $platform, keyId: $keyId, timestamp: $timestamp)';
}

/// Server verification response
@immutable
final class VerificationResult {
  /// Whether verification passed
  final bool isValid;

  /// Session token for authenticated requests
  final String? sessionToken;

  /// Session expiry time
  final DateTime? expiresAt;

  /// Detailed verification info
  final VerificationDetails? details;

  /// Error message if verification failed
  final String? errorMessage;

  const VerificationResult({
    required this.isValid,
    this.sessionToken,
    this.expiresAt,
    this.details,
    this.errorMessage,
  });

  factory VerificationResult.fromMap(Map<String, dynamic> map) {
    return VerificationResult(
      isValid: map['is_valid'] as bool? ?? false,
      sessionToken: map['session_token'] as String?,
      expiresAt: map['expires_at'] != null
          ? DateTime.parse(map['expires_at'] as String)
          : null,
      details: map['details'] != null
          ? VerificationDetails.fromMap(
              Map<String, dynamic>.from(map['details'] as Map))
          : null,
      errorMessage: map['error'] as String?,
    );
  }

  bool get hasValidSession =>
      isValid && sessionToken != null && expiresAt?.isAfter(DateTime.now()) == true;

  @override
  String toString() =>
      'VerificationResult(isValid: $isValid, hasSession: ${sessionToken != null})';
}

/// Detailed verification information
@immutable
final class VerificationDetails {
  /// Device integrity level (Android)
  final List<String> deviceIntegrity;

  /// App integrity status
  final String? appIntegrity;

  /// Account licensing (Android)
  final String? accountDetails;

  /// App version code
  final int? versionCode;

  /// Certificate chain valid (iOS)
  final bool? certificateValid;

  const VerificationDetails({
    this.deviceIntegrity = const [],
    this.appIntegrity,
    this.accountDetails,
    this.versionCode,
    this.certificateValid,
  });

  factory VerificationDetails.fromMap(Map<String, dynamic> map) {
    return VerificationDetails(
      deviceIntegrity:
          List<String>.from(map['device_integrity'] as List? ?? []),
      appIntegrity: map['app_integrity'] as String?,
      accountDetails: map['account_details'] as String?,
      versionCode: map['version_code'] as int?,
      certificateValid: map['certificate_valid'] as bool?,
    );
  }

  bool get meetsStrongIntegrity =>
      deviceIntegrity.contains('MEETS_STRONG_INTEGRITY');

  bool get meetsDeviceIntegrity =>
      deviceIntegrity.contains('MEETS_DEVICE_INTEGRITY');

  bool get meetsBasicIntegrity =>
      deviceIntegrity.contains('MEETS_BASIC_INTEGRITY');
}
