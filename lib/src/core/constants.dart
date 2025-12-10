/// Platform channel name
const String kChannelName = 'com.app.security/integrity';

/// Method names for platform channel
abstract final class MethodNames {
  static const String requestAttestation = 'requestAttestation';
  static const String getDeviceInfo = 'getDeviceInfo';
  static const String checkRoot = 'checkRoot';
  static const String checkEmulator = 'checkEmulator';
  static const String checkHooking = 'checkHooking';
  static const String verifySignature = 'verifySignature';
}

/// API endpoints
abstract final class ApiEndpoints {
  static const String nonce = '/api/v1/security/nonce';
  static const String verify = '/api/v1/security/verify';
  static const String status = '/api/v1/security/status';
}

/// HTTP headers
abstract final class HttpHeaders {
  static const String attestationToken = 'X-Attestation-Token';
  static const String contentType = 'Content-Type';
  static const String applicationJson = 'application/json';
}

/// Cache keys
abstract final class CacheKeys {
  static const String attestationResult = 'attestation_result';
  static const String sessionToken = 'session_token';
  static const String deviceInfo = 'device_info';
}

/// Threat codes
abstract final class ThreatCodes {
  static const String rootDetected = 'ROOT_DETECTED';
  static const String jailbreakDetected = 'JAILBREAK_DETECTED';
  static const String emulatorDetected = 'EMULATOR_DETECTED';
  static const String simulatorDetected = 'SIMULATOR_DETECTED';
  static const String hookingDetected = 'HOOKING_DETECTED';
  static const String signatureMismatch = 'SIGNATURE_MISMATCH';
  static const String debugMode = 'DEBUG_MODE';
  static const String attestationFailed = 'ATTESTATION_FAILED';
  static const String unofficialInstall = 'UNOFFICIAL_INSTALL';
  static const String tamperingDetected = 'TAMPERING_DETECTED';
  static const String networkError = 'NETWORK_ERROR';
  static const String serviceUnavailable = 'SERVICE_UNAVAILABLE';
}

/// Verdict types from Play Integrity
abstract final class PlayIntegrityVerdicts {
  static const String meetsBasicIntegrity = 'MEETS_BASIC_INTEGRITY';
  static const String meetsDeviceIntegrity = 'MEETS_DEVICE_INTEGRITY';
  static const String meetsStrongIntegrity = 'MEETS_STRONG_INTEGRITY';
}
