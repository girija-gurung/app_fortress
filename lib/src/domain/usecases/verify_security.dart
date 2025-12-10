import '../../core/config.dart';
import '../../core/errors.dart';
import '../../core/logger.dart';
import '../entities/attestation.dart';
import '../entities/device_info.dart';
import '../entities/security_status.dart';
import '../entities/threat.dart';
import '../repositories/security_repository.dart';

/// Use case for comprehensive security verification
final class VerifySecurityUseCase {
  final SecurityRepository _repository;
  final SecurityConfig _config;

  const VerifySecurityUseCase({
    required SecurityRepository repository,
    required SecurityConfig config,
  })  : _repository = repository,
        _config = config;

  /// Execute full security verification
  Future<Result<SecurityStatus>> execute({
    bool forceRefresh = false,
    bool quickCheckOnly = false,
  }) async {
    securityLog.info('Starting security verification (force: $forceRefresh, quick: $quickCheckOnly)');

    // Check cache first if not forcing refresh
    if (!forceRefresh) {
      final cached = await _repository.getCachedStatus();
      if (cached != null && !_isCacheExpired(cached)) {
        securityLog.debug('Returning cached security status');
        return Success(cached.copyWith(fromCache: true));
      }
    }

    // Collect threats
    final threats = <SecurityThreat>[];

    // Get device info
    final deviceInfoResult = await _repository.getDeviceInfo();
    DeviceSecurityInfo? deviceInfo;

    if (deviceInfoResult case Success(value: final info)) {
      deviceInfo = info;
      securityLog.debug('Device info retrieved: $info');

      // Evaluate device security
      threats.addAll(_evaluateDeviceInfo(info));
    } else if (deviceInfoResult case Failure(exception: final e)) {
      securityLog.warning('Failed to get device info: $e');
    }

    // Check root/jailbreak
    final rootResult = await _repository.checkRootStatus();
    if (rootResult case Success(value: true)) {
      final isBlocking = _config.strictRootCheck;
      if (deviceInfo?.platform == Platform.ios) {
        threats.add(SecurityThreat.jailbreakDetected(isBlocking: isBlocking));
      } else {
        threats.add(SecurityThreat.rootDetected(isBlocking: isBlocking));
      }
    }

    // Check emulator
    final emulatorResult = await _repository.checkEmulatorStatus();
    if (emulatorResult case Success(value: true)) {
      final isBlocking = !_config.allowEmulator;
      if (deviceInfo?.platform == Platform.ios) {
        threats.add(SecurityThreat.simulatorDetected(isBlocking: isBlocking));
      } else {
        threats.add(SecurityThreat.emulatorDetected(isBlocking: isBlocking));
      }
    }

    // Check hooking
    final hookingResult = await _repository.checkHookingStatus();
    if (hookingResult case Success(value: true)) {
      threats.add(SecurityThreat.hookingDetected(isBlocking: true));
    }

    // Verify signature
    if (_config.expectedSignatures.isNotEmpty) {
      final sigResult = await _repository.verifySignature(_config.expectedSignatures);
      if (sigResult case Success(value: false)) {
        threats.add(SecurityThreat.signatureMismatch(isBlocking: true));
      }
    }

    // If quick check only or critical threats found, return early
    if (quickCheckOnly || threats.any((t) => t.isBlocking)) {
      final status = SecurityStatus.fromThreats(
        threats: threats,
        deviceInfo: deviceInfo,
      );
      await _repository.cacheStatus(status);
      return Success(status);
    }

    // Server attestation
    VerificationResult? verificationResult;
    String? sessionToken;
    DateTime? sessionExpiresAt;

    try {
      final attestationResult = await _performServerAttestation(deviceInfo);
      if (attestationResult case Success(value: final result)) {
        verificationResult = result;
        if (result.isValid) {
          sessionToken = result.sessionToken;
          sessionExpiresAt = result.expiresAt;
          if (sessionToken != null && sessionExpiresAt != null) {
            await _repository.storeSessionToken(sessionToken, sessionExpiresAt);
          }
        } else {
          threats.add(SecurityThreat.attestationFailed(
            reason: result.errorMessage,
            isBlocking: true,
          ));
        }
      } else if (attestationResult case Failure(exception: final e)) {
        securityLog.warning('Attestation failed: $e');
        if (e is NetworkSecurityException) {
          threats.add(SecurityThreat.networkError(message: e.message));
        } else if (e is AttestationException) {
          if (e.reason == AttestationFailureReason.serviceUnavailable) {
            threats.add(SecurityThreat.serviceUnavailable());
          } else {
            threats.add(SecurityThreat.attestationFailed(
              reason: e.message,
              isBlocking: true,
            ));
          }
        }
      }
    } catch (e, stackTrace) {
      securityLog.error('Unexpected attestation error', e, stackTrace);
      threats.add(SecurityThreat.networkError(message: e.toString()));
    }

    final status = SecurityStatus.fromThreats(
      threats: threats,
      deviceInfo: deviceInfo,
      verificationResult: verificationResult,
      sessionToken: sessionToken,
      sessionExpiresAt: sessionExpiresAt,
    );

    await _repository.cacheStatus(status);
    securityLog.info('Security verification complete: ${status.level.name}');

    return Success(status);
  }

  /// Quick local security check without server attestation
  Future<Result<SecurityStatus>> executeQuickCheck() async {
    return execute(quickCheckOnly: true);
  }

  List<SecurityThreat> _evaluateDeviceInfo(DeviceSecurityInfo info) {
    final threats = <SecurityThreat>[];

    if (info.isDebuggable && !_config.allowDebugMode) {
      threats.add(SecurityThreat.debugMode(isBlocking: false));
    }

    if (!info.isOfficialInstall) {
      threats.add(SecurityThreat.unofficialInstall(
        source: info.installSource,
        isBlocking: false,
      ));
    }

    return threats;
  }

  Future<Result<VerificationResult>> _performServerAttestation(
    DeviceSecurityInfo? deviceInfo,
  ) async {
    // Get nonce
    final nonceResult = await _repository.getNonce();
    if (nonceResult case Failure(exception: final e)) {
      return Failure(e);
    }

    final nonce = (nonceResult as Success<String>).value;
    securityLog.debug('Received nonce for attestation');

    // Request attestation from platform
    final attestationResult = await _repository.requestAttestation(nonce);
    if (attestationResult case Failure(exception: final e)) {
      return Failure(e);
    }

    final attestation = (attestationResult as Success<AttestationResult>).value;
    securityLog.debug('Received attestation token from platform');

    // Verify with server
    return _repository.verifyAttestation(
      attestation: attestation,
      nonce: nonce,
      deviceInfo: deviceInfo ?? DeviceSecurityInfo(
        platform: Platform.unknown,
        timestamp: DateTime.now(),
      ),
    );
  }

  bool _isCacheExpired(SecurityStatus status) {
    final age = DateTime.now().difference(status.timestamp);
    return age > _config.attestationCacheDuration;
  }
}
