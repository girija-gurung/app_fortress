import 'dart:async';

import '../../core/config.dart';
import '../../core/errors.dart';
import '../../domain/entities/attestation.dart';
import '../../domain/entities/device_info.dart';
import '../../domain/entities/security_status.dart';
import '../../domain/repositories/security_repository.dart';
import '../datasources/local_security_datasource.dart';
import '../datasources/remote_security_datasource.dart';

/// Implementation of SecurityRepository
final class SecurityRepositoryImpl implements SecurityRepository {
  final LocalSecurityDataSource _localDataSource;
  final RemoteSecurityDataSource _remoteDataSource;
  final SecurityConfig _config;

  // In-memory cache
  SecurityStatus? _cachedStatus;
  String? _sessionToken;
  DateTime? _sessionExpiresAt;

  SecurityRepositoryImpl({
    required LocalSecurityDataSource localDataSource,
    required RemoteSecurityDataSource remoteDataSource,
    required SecurityConfig config,
  })  : _localDataSource = localDataSource,
        _remoteDataSource = remoteDataSource,
        _config = config;

  @override
  Future<Result<DeviceSecurityInfo>> getDeviceInfo() {
    return _localDataSource.getDeviceInfo();
  }

  @override
  Future<Result<bool>> checkRootStatus() {
    return _localDataSource.checkRoot();
  }

  @override
  Future<Result<bool>> checkEmulatorStatus() {
    return _localDataSource.checkEmulator();
  }

  @override
  Future<Result<bool>> checkHookingStatus() {
    return _localDataSource.checkHooking();
  }

  @override
  Future<Result<bool>> verifySignature(List<String> expectedSignatures) {
    return _localDataSource.verifySignature(expectedSignatures);
  }

  @override
  Future<Result<AttestationResult>> requestAttestation(String nonce) async {
    var retryCount = 0;

    while (retryCount < _config.maxRetryAttempts) {
      final result = await _localDataSource.requestAttestation(nonce);

      if (result.isSuccess) {
        return result;
      }

      // Check if error is retryable
      if (result case Failure(exception: final e)) {
        if (e is AttestationException) {
          // Don't retry for non-retryable errors
          if (e.reason == AttestationFailureReason.serviceUnavailable ||
              e.reason == AttestationFailureReason.invalidNonce) {
            return result;
          }
        }
      }

      retryCount++;
      if (retryCount < _config.maxRetryAttempts) {
        await Future.delayed(_config.retryDelay);
      }
    }

    return _localDataSource.requestAttestation(nonce);
  }

  @override
  Future<Result<String>> getNonce() async {
    var retryCount = 0;

    while (retryCount < _config.maxRetryAttempts) {
      final result = await _remoteDataSource.getNonce();

      if (result.isSuccess) {
        return result;
      }

      retryCount++;
      if (retryCount < _config.maxRetryAttempts) {
        await Future.delayed(_config.retryDelay);
      }
    }

    return _remoteDataSource.getNonce();
  }

  @override
  Future<Result<VerificationResult>> verifyAttestation({
    required AttestationResult attestation,
    required String nonce,
    required DeviceSecurityInfo deviceInfo,
  }) async {
    var retryCount = 0;

    while (retryCount < _config.maxRetryAttempts) {
      final result = await _remoteDataSource.verifyAttestation(
        attestation: attestation,
        nonce: nonce,
        deviceInfo: deviceInfo,
      );

      if (result.isSuccess) {
        return result;
      }

      // Check if error is retryable
      if (result case Failure(exception: final e)) {
        if (e is AttestationException) {
          // Don't retry for verification failures
          if (e.reason == AttestationFailureReason.verificationFailed) {
            return result;
          }
        }
      }

      retryCount++;
      if (retryCount < _config.maxRetryAttempts) {
        await Future.delayed(_config.retryDelay);
      }
    }

    return _remoteDataSource.verifyAttestation(
      attestation: attestation,
      nonce: nonce,
      deviceInfo: deviceInfo,
    );
  }

  @override
  Future<SecurityStatus?> getCachedStatus() async {
    if (_cachedStatus == null) return null;

    // Check if cache is still valid
    final age = DateTime.now().difference(_cachedStatus!.timestamp);
    if (age > _config.attestationCacheDuration) {
      _cachedStatus = null;
      return null;
    }

    return _cachedStatus;
  }

  @override
  Future<void> cacheStatus(SecurityStatus status) async {
    _cachedStatus = status;
  }

  @override
  Future<void> clearCache() async {
    _cachedStatus = null;
  }

  @override
  String? getSessionToken() {
    if (_sessionToken == null || _sessionExpiresAt == null) {
      return null;
    }

    if (_sessionExpiresAt!.isBefore(DateTime.now())) {
      _sessionToken = null;
      _sessionExpiresAt = null;
      return null;
    }

    return _sessionToken;
  }

  @override
  Future<void> storeSessionToken(String token, DateTime expiresAt) async {
    _sessionToken = token;
    _sessionExpiresAt = expiresAt;
  }

  @override
  Future<void> clearSession() async {
    _sessionToken = null;
    _sessionExpiresAt = null;
  }

  /// Clean up resources
  void dispose() {
    _remoteDataSource.dispose();
  }
}
