import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../core/constants.dart';
import '../../core/errors.dart';
import '../../core/logger.dart';
import '../../domain/entities/attestation.dart' as entities;
import '../../domain/entities/device_info.dart';

/// Local data source for platform-specific security operations
final class LocalSecurityDataSource {
  static const _channel = MethodChannel(kChannelName);

  /// Request attestation token from platform
  Future<Result<entities.AttestationResult>> requestAttestation(
    String nonce,
  ) async {
    try {
      securityLog.debug('Requesting attestation with nonce');

      final result = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        MethodNames.requestAttestation,
        {'nonce': nonce},
      );

      if (result == null) {
        return const Failure(AttestationException(
          'No attestation result returned',
          reason: AttestationFailureReason.tokenGenerationFailed,
        ));
      }

      final map = Map<String, dynamic>.from(result);

      // Check for error
      if (map['error'] != null) {
        final errorCode = map['error_code'] as String?;
        return Failure(_mapPlatformError(
          map['error'] as String,
          errorCode,
        ));
      }

      return Success(entities.AttestationResult.fromMap(map));
    } on PlatformException catch (e) {
      securityLog.error('Platform exception during attestation', e);
      return Failure(_mapPlatformError(e.message ?? 'Unknown error', e.code));
    } on MissingPluginException catch (e) {
      securityLog.error('Missing plugin for attestation', e);
      return const Failure(AttestationException(
        'Security plugin not available',
        reason: AttestationFailureReason.serviceUnavailable,
      ));
    } catch (e, stackTrace) {
      securityLog.error('Unexpected error during attestation', e, stackTrace);
      return Failure(AttestationException(
        e.toString(),
        reason: AttestationFailureReason.unknown,
        cause: e,
        stackTrace: stackTrace,
      ));
    }
  }

  /// Get comprehensive device security information
  Future<Result<DeviceSecurityInfo>> getDeviceInfo() async {
    try {
      securityLog.debug('Getting device info');

      final result = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        MethodNames.getDeviceInfo,
      );

      if (result == null) {
        return _createBasicDeviceInfo();
      }

      return Success(DeviceSecurityInfo.fromMap(
        Map<String, dynamic>.from(result),
      ));
    } on PlatformException catch (e) {
      securityLog.warning('Platform exception getting device info', e);
      return _createBasicDeviceInfo();
    } on MissingPluginException {
      securityLog.warning('Missing plugin for device info');
      return _createBasicDeviceInfo();
    } catch (e, stackTrace) {
      securityLog.error('Error getting device info', e, stackTrace);
      return _createBasicDeviceInfo();
    }
  }

  /// Check if device is rooted/jailbroken
  Future<Result<bool>> checkRoot() async {
    try {
      final result = await _channel.invokeMethod<bool>(MethodNames.checkRoot);
      return Success(result ?? false);
    } on PlatformException catch (e) {
      securityLog.warning('Platform exception checking root', e);
      return const Success(false);
    } on MissingPluginException {
      return const Success(false);
    } catch (e) {
      securityLog.error('Error checking root', e);
      return const Success(false);
    }
  }

  /// Check if running on emulator/simulator
  Future<Result<bool>> checkEmulator() async {
    try {
      final result = await _channel.invokeMethod<bool>(MethodNames.checkEmulator);
      return Success(result ?? false);
    } on PlatformException catch (e) {
      securityLog.warning('Platform exception checking emulator', e);
      return const Success(false);
    } on MissingPluginException {
      return const Success(false);
    } catch (e) {
      securityLog.error('Error checking emulator', e);
      return const Success(false);
    }
  }

  /// Check for hooking frameworks
  Future<Result<bool>> checkHooking() async {
    try {
      final result = await _channel.invokeMethod<bool>(MethodNames.checkHooking);
      return Success(result ?? false);
    } on PlatformException catch (e) {
      securityLog.warning('Platform exception checking hooking', e);
      return const Success(false);
    } on MissingPluginException {
      return const Success(false);
    } catch (e) {
      securityLog.error('Error checking hooking', e);
      return const Success(false);
    }
  }

  /// Verify app signature against expected values
  Future<Result<bool>> verifySignature(List<String> expectedSignatures) async {
    if (expectedSignatures.isEmpty) {
      return const Success(true);
    }

    try {
      final result = await _channel.invokeMethod<bool>(
        MethodNames.verifySignature,
        {'expected_signatures': expectedSignatures},
      );
      return Success(result ?? false);
    } on PlatformException catch (e) {
      securityLog.warning('Platform exception verifying signature', e);
      return const Success(false);
    } on MissingPluginException {
      // If plugin not available, we can't verify so assume false
      return const Success(false);
    } catch (e) {
      securityLog.error('Error verifying signature', e);
      return const Success(false);
    }
  }

  Result<DeviceSecurityInfo> _createBasicDeviceInfo() {
    return Success(DeviceSecurityInfo(
      platform: _getCurrentPlatform(),
      isDebuggable: kDebugMode,
      timestamp: DateTime.now(),
    ));
  }

  entities.Platform _getCurrentPlatform() {
    if (Platform.isAndroid) return entities.Platform.android;
    if (Platform.isIOS) return entities.Platform.ios;
    return entities.Platform.unknown;
  }

  AttestationException _mapPlatformError(String message, String? code) {
    final reason = switch (code) {
      'SERVICE_UNAVAILABLE' ||
      'API_NOT_AVAILABLE' =>
        AttestationFailureReason.serviceUnavailable,
      'NETWORK_ERROR' => AttestationFailureReason.networkError,
      'INVALID_NONCE' => AttestationFailureReason.invalidNonce,
      'TOKEN_ERROR' ||
      'GENERATION_FAILED' =>
        AttestationFailureReason.tokenGenerationFailed,
      'RATE_LIMITED' => AttestationFailureReason.rateLimited,
      _ => AttestationFailureReason.unknown,
    };

    return AttestationException(message, reason: reason, code: code);
  }
}
