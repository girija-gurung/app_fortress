import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../../core/config.dart';
import '../../core/constants.dart';
import '../../core/errors.dart';
import '../../core/logger.dart';
import '../../domain/entities/attestation.dart';
import '../../domain/entities/device_info.dart';

/// Remote data source for server-side security operations
final class RemoteSecurityDataSource {
  final SecurityConfig _config;
  final http.Client _httpClient;

  RemoteSecurityDataSource({
    required SecurityConfig config,
    http.Client? httpClient,
  })  : _config = config,
        _httpClient = httpClient ?? http.Client();

  /// Get nonce for attestation
  Future<Result<String>> getNonce() async {
    try {
      securityLog.debug('Requesting nonce from server');

      final uri = Uri.parse('${_config.apiBaseUrl}${ApiEndpoints.nonce}');

      final response = await _httpClient
          .post(
            uri,
            headers: {HttpHeaders.contentType: HttpHeaders.applicationJson},
          )
          .timeout(_config.requestTimeout);

      if (response.statusCode == 200) {
        final body = json.decode(response.body) as Map<String, dynamic>;
        final nonce = body['nonce'] as String?;

        if (nonce == null || nonce.isEmpty) {
          return const Failure(NetworkSecurityException(
            'Invalid nonce response',
            code: 'INVALID_RESPONSE',
          ));
        }

        securityLog.debug('Received nonce successfully');
        return Success(nonce);
      }

      return Failure(NetworkSecurityException(
        'Failed to get nonce: ${response.statusCode}',
        statusCode: response.statusCode,
        code: 'HTTP_ERROR',
      ));
    } on SocketException catch (e) {
      securityLog.error('Socket exception getting nonce', e);
      return Failure(NetworkSecurityException(
        'Network error: ${e.message}',
        code: 'SOCKET_ERROR',
        cause: e,
      ));
    } on TimeoutException catch (e) {
      securityLog.error('Timeout getting nonce', e);
      return Failure(SecurityTimeoutException(
        'Request timed out',
        timeout: _config.requestTimeout,
        cause: e,
      ));
    } on http.ClientException catch (e) {
      securityLog.error('HTTP client exception getting nonce', e);
      return Failure(NetworkSecurityException(
        'HTTP error: ${e.message}',
        code: 'CLIENT_ERROR',
        cause: e,
      ));
    } catch (e, stackTrace) {
      securityLog.error('Unexpected error getting nonce', e, stackTrace);
      return Failure(NetworkSecurityException(
        e.toString(),
        code: 'UNKNOWN',
        cause: e,
        stackTrace: stackTrace,
      ));
    }
  }

  /// Verify attestation with server
  Future<Result<VerificationResult>> verifyAttestation({
    required AttestationResult attestation,
    required String nonce,
    required DeviceSecurityInfo deviceInfo,
  }) async {
    try {
      securityLog.debug('Verifying attestation with server');

      final uri = Uri.parse('${_config.apiBaseUrl}${ApiEndpoints.verify}');

      final body = {
        'token': attestation.token,
        'platform': attestation.platform.name,
        'nonce': nonce,
        'key_id': attestation.keyId,
        'device_info': deviceInfo.toMap(),
        'timestamp': DateTime.now().toIso8601String(),
      };

      final response = await _httpClient
          .post(
            uri,
            headers: {HttpHeaders.contentType: HttpHeaders.applicationJson},
            body: json.encode(body),
          )
          .timeout(_config.requestTimeout);

      if (response.statusCode == 200) {
        final responseBody = json.decode(response.body) as Map<String, dynamic>;
        final result = VerificationResult.fromMap(responseBody);
        securityLog.debug('Attestation verification complete: ${result.isValid}');
        return Success(result);
      }

      // Handle specific error codes
      if (response.statusCode == 401) {
        return const Failure(AttestationException(
          'Attestation verification failed',
          reason: AttestationFailureReason.verificationFailed,
        ));
      }

      if (response.statusCode == 429) {
        return const Failure(AttestationException(
          'Rate limited',
          reason: AttestationFailureReason.rateLimited,
        ));
      }

      String? errorMessage;
      try {
        final errorBody = json.decode(response.body) as Map<String, dynamic>;
        errorMessage = errorBody['error'] as String? ??
            errorBody['message'] as String? ??
            errorBody['detail'] as String?;
      } catch (_) {
        errorMessage = response.body;
      }

      return Failure(NetworkSecurityException(
        'Verification failed: ${errorMessage ?? response.statusCode}',
        statusCode: response.statusCode,
        code: 'HTTP_ERROR',
      ));
    } on SocketException catch (e) {
      securityLog.error('Socket exception during verification', e);
      return Failure(NetworkSecurityException(
        'Network error: ${e.message}',
        code: 'SOCKET_ERROR',
        cause: e,
      ));
    } on TimeoutException catch (e) {
      securityLog.error('Timeout during verification', e);
      return Failure(SecurityTimeoutException(
        'Request timed out',
        timeout: _config.requestTimeout,
        cause: e,
      ));
    } on http.ClientException catch (e) {
      securityLog.error('HTTP client exception during verification', e);
      return Failure(NetworkSecurityException(
        'HTTP error: ${e.message}',
        code: 'CLIENT_ERROR',
        cause: e,
      ));
    } catch (e, stackTrace) {
      securityLog.error('Unexpected error during verification', e, stackTrace);
      return Failure(NetworkSecurityException(
        e.toString(),
        code: 'UNKNOWN',
        cause: e,
        stackTrace: stackTrace,
      ));
    }
  }

  /// Close the HTTP client
  void dispose() {
    _httpClient.close();
  }
}
