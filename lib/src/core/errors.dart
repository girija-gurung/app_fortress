/// Base class for all security-related exceptions
sealed class SecurityException implements Exception {
  final String message;
  final String? code;
  final Object? cause;
  final StackTrace? stackTrace;

  const SecurityException(
    this.message, {
    this.code,
    this.cause,
    this.stackTrace,
  });

  @override
  String toString() => 'SecurityException[$code]: $message';
}

/// Platform-specific operation failed
final class PlatformSecurityException extends SecurityException {
  final String platform;

  const PlatformSecurityException(
    super.message, {
    required this.platform,
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'PlatformSecurityException[$platform][$code]: $message';
}

/// Attestation process failed
final class AttestationException extends SecurityException {
  final AttestationFailureReason reason;

  const AttestationException(
    super.message, {
    required this.reason,
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'AttestationException[${reason.name}]: $message';
}

/// Reasons for attestation failure
enum AttestationFailureReason {
  /// Service not available on device
  serviceUnavailable,

  /// Network error during attestation
  networkError,

  /// Invalid nonce received
  invalidNonce,

  /// Token generation failed
  tokenGenerationFailed,

  /// Server verification failed
  verificationFailed,

  /// Session expired
  sessionExpired,

  /// Rate limited
  rateLimited,

  /// Unknown error
  unknown,
}

/// Network operation failed
final class NetworkSecurityException extends SecurityException {
  final int? statusCode;

  const NetworkSecurityException(
    super.message, {
    this.statusCode,
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'NetworkSecurityException[$statusCode]: $message';
}

/// Configuration error
final class ConfigurationException extends SecurityException {
  const ConfigurationException(
    super.message, {
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'ConfigurationException: $message';
}

/// Security check failed (critical threat detected)
final class SecurityCheckFailedException extends SecurityException {
  final List<String> threats;

  const SecurityCheckFailedException(
    super.message, {
    required this.threats,
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'SecurityCheckFailedException: $message (threats: $threats)';
}

/// Timeout exception
final class SecurityTimeoutException extends SecurityException {
  final Duration timeout;

  const SecurityTimeoutException(
    super.message, {
    required this.timeout,
    super.code,
    super.cause,
    super.stackTrace,
  });

  @override
  String toString() => 'SecurityTimeoutException: $message (timeout: ${timeout.inSeconds}s)';
}

/// Result type for operations that can fail
sealed class Result<T> {
  const Result();

  bool get isSuccess => this is Success<T>;
  bool get isFailure => this is Failure<T>;

  T? get valueOrNull => switch (this) {
        Success(value: final v) => v,
        Failure() => null,
      };

  SecurityException? get exceptionOrNull => switch (this) {
        Success() => null,
        Failure(exception: final e) => e,
      };

  R fold<R>({
    required R Function(T value) onSuccess,
    required R Function(SecurityException exception) onFailure,
  }) {
    return switch (this) {
      Success(value: final v) => onSuccess(v),
      Failure(exception: final e) => onFailure(e),
    };
  }

  Result<R> map<R>(R Function(T value) transform) {
    return switch (this) {
      Success(value: final v) => Success(transform(v)),
      Failure(exception: final e) => Failure(e),
    };
  }

  Future<Result<R>> mapAsync<R>(Future<R> Function(T value) transform) async {
    return switch (this) {
      Success(value: final v) => Success(await transform(v)),
      Failure(exception: final e) => Failure(e),
    };
  }
}

final class Success<T> extends Result<T> {
  final T value;
  const Success(this.value);
}

final class Failure<T> extends Result<T> {
  final SecurityException exception;
  const Failure(this.exception);
}
