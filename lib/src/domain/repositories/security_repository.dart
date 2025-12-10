import '../../core/errors.dart';
import '../entities/attestation.dart';
import '../entities/device_info.dart';
import '../entities/security_status.dart';

/// Repository interface for security operations
abstract interface class SecurityRepository {
  /// Get current device security information
  Future<Result<DeviceSecurityInfo>> getDeviceInfo();

  /// Check if device is rooted/jailbroken
  Future<Result<bool>> checkRootStatus();

  /// Check if running on emulator/simulator
  Future<Result<bool>> checkEmulatorStatus();

  /// Check for hooking frameworks
  Future<Result<bool>> checkHookingStatus();

  /// Verify app signature
  Future<Result<bool>> verifySignature(List<String> expectedSignatures);

  /// Request attestation token from platform
  Future<Result<AttestationResult>> requestAttestation(String nonce);

  /// Get nonce from server for attestation
  Future<Result<String>> getNonce();

  /// Verify attestation with server
  Future<Result<VerificationResult>> verifyAttestation({
    required AttestationResult attestation,
    required String nonce,
    required DeviceSecurityInfo deviceInfo,
  });

  /// Get cached security status if available and valid
  Future<SecurityStatus?> getCachedStatus();

  /// Cache security status
  Future<void> cacheStatus(SecurityStatus status);

  /// Clear cached data
  Future<void> clearCache();

  /// Get stored session token
  String? getSessionToken();

  /// Store session token
  Future<void> storeSessionToken(String token, DateTime expiresAt);

  /// Clear session
  Future<void> clearSession();
}
