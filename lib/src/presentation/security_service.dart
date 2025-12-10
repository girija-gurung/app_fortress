import 'dart:async';

import '../core/config.dart';
import '../core/errors.dart';
import '../core/logger.dart';
import '../data/datasources/local_security_datasource.dart';
import '../data/datasources/remote_security_datasource.dart';
import '../data/repositories/security_repository_impl.dart';
import '../domain/entities/security_status.dart';
import '../domain/usecases/verify_security.dart';

/// Main security service for app usage
/// 
/// Example:
/// ```dart
/// final security = SecurityService(
///   config: SecurityConfig.production(
///     apiBaseUrl: 'https://api.example.com',
///     expectedSignatures: ['ABC123...'],
///   ),
/// );
/// 
/// final status = await security.verify();
/// if (status.shouldBlockApp) {
///   // Block the app
/// }
/// ```
final class SecurityService {
  final SecurityConfig _config;
  late final SecurityRepositoryImpl _repository;
  late final VerifySecurityUseCase _verifyUseCase;

  bool _initialized = false;
  SecurityStatus? _lastStatus;
  final _statusController = StreamController<SecurityStatus>.broadcast();

  SecurityService({required SecurityConfig config}) : _config = config {
    _initialize();
  }

  void _initialize() {
    if (_initialized) return;

    // Configure logger
    SecurityLogger.instance.configure(
      enabled: _config.enableLogging,
      minLevel: LogLevel.debug,
    );

    // Create dependencies
    final localDataSource = LocalSecurityDataSource();
    final remoteDataSource = RemoteSecurityDataSource(config: _config);

    _repository = SecurityRepositoryImpl(
      localDataSource: localDataSource,
      remoteDataSource: remoteDataSource,
      config: _config,
    );

    _verifyUseCase = VerifySecurityUseCase(
      repository: _repository,
      config: _config,
    );

    _initialized = true;
    securityLog.info('Security service initialized');
  }

  /// Stream of security status updates
  Stream<SecurityStatus> get statusStream => _statusController.stream;

  /// Last known security status
  SecurityStatus? get lastStatus => _lastStatus;

  /// Current session token (if valid)
  String? get sessionToken => _repository.getSessionToken();

  /// Whether there's a valid session
  bool get hasValidSession => sessionToken != null;

  /// Perform full security verification
  /// 
  /// [forceRefresh] - Skip cache and perform fresh verification
  Future<SecurityStatus> verify({bool forceRefresh = false}) async {
    final result = await _verifyUseCase.execute(forceRefresh: forceRefresh);

    return result.fold(
      onSuccess: (status) {
        _lastStatus = status;
        _statusController.add(status);
        return status;
      },
      onFailure: (exception) {
        final status = SecurityStatus.unknown(reason: exception.message);
        _lastStatus = status;
        _statusController.add(status);
        return status;
      },
    );
  }

  /// Quick local security check (no server attestation)
  Future<SecurityStatus> quickCheck() async {
    final result = await _verifyUseCase.executeQuickCheck();

    return result.fold(
      onSuccess: (status) {
        _lastStatus = status;
        _statusController.add(status);
        return status;
      },
      onFailure: (exception) {
        final status = SecurityStatus.unknown(reason: exception.message);
        _lastStatus = status;
        _statusController.add(status);
        return status;
      },
    );
  }

  /// Verify security for a sensitive operation
  /// 
  /// Throws [SecurityCheckFailedException] if verification fails
  Future<void> requireSecureEnvironment() async {
    final status = await verify(forceRefresh: true);

    if (status.shouldBlockApp) {
      throw SecurityCheckFailedException(
        'Security verification failed',
        threats: status.blockingThreats.map((t) => t.code).toList(),
      );
    }
  }

  /// Clear all cached data and session
  Future<void> clearAll() async {
    await _repository.clearCache();
    await _repository.clearSession();
    _lastStatus = null;
    securityLog.info('Security cache and session cleared');
  }

  /// Dispose resources
  void dispose() {
    _statusController.close();
    _repository.dispose();
    securityLog.info('Security service disposed');
  }
}

/// Extension for easy http client integration
extension SecurityServiceHttpExtension on SecurityService {
  /// Get headers for authenticated requests
  Map<String, String> getAuthHeaders() {
    final token = sessionToken;
    if (token == null) return {};

    return {'X-Attestation-Token': token};
  }
}
