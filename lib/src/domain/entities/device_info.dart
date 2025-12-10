import 'package:flutter/foundation.dart';

import 'attestation.dart';

/// Comprehensive device security information
@immutable
final class DeviceSecurityInfo {
  /// Platform type
  final Platform platform;

  /// Device model
  final String? model;

  /// Device manufacturer
  final String? manufacturer;

  /// OS version
  final String? osVersion;

  /// App version name
  final String? appVersion;

  /// App version code/build number
  final int? appVersionCode;

  /// Package name (Android) / Bundle ID (iOS)
  final String? packageName;

  /// Whether device is rooted/jailbroken
  final bool isRooted;

  /// Whether running on emulator/simulator
  final bool isEmulator;

  /// Whether hooking frameworks detected
  final bool hookingDetected;

  /// Whether app is debuggable
  final bool isDebuggable;

  /// Install source (Play Store, App Store, Unknown)
  final InstallSource installSource;

  /// Platform-specific security info
  final PlatformSecurityInfo? platformInfo;

  /// Detection timestamp
  final DateTime timestamp;

  const DeviceSecurityInfo({
    required this.platform,
    this.model,
    this.manufacturer,
    this.osVersion,
    this.appVersion,
    this.appVersionCode,
    this.packageName,
    this.isRooted = false,
    this.isEmulator = false,
    this.hookingDetected = false,
    this.isDebuggable = false,
    this.installSource = InstallSource.unknown,
    this.platformInfo,
    required this.timestamp,
  });

  factory DeviceSecurityInfo.fromMap(Map<String, dynamic> map) {
    final platform = Platform.fromString(map['platform'] as String? ?? '');
    return DeviceSecurityInfo(
      platform: platform,
      model: map['model'] as String?,
      manufacturer: map['manufacturer'] as String?,
      osVersion: map['os_version'] as String?,
      appVersion: map['app_version'] as String?,
      appVersionCode: map['app_version_code'] as int?,
      packageName: map['package_name'] as String?,
      isRooted: map['is_rooted'] as bool? ?? false,
      isEmulator: map['is_emulator'] as bool? ?? false,
      hookingDetected: map['hooking_detected'] as bool? ?? false,
      isDebuggable: map['is_debuggable'] as bool? ?? false,
      installSource: InstallSource.fromString(map['install_source'] as String?),
      platformInfo: map['platform_info'] != null
          ? PlatformSecurityInfo.fromMap(
              platform,
              Map<String, dynamic>.from(map['platform_info'] as Map),
            )
          : null,
      timestamp: map['timestamp'] != null
          ? DateTime.fromMillisecondsSinceEpoch(map['timestamp'] as int)
          : DateTime.now(),
    );
  }

  Map<String, dynamic> toMap() {
    return {
      'platform': platform.name,
      'model': model,
      'manufacturer': manufacturer,
      'os_version': osVersion,
      'app_version': appVersion,
      'app_version_code': appVersionCode,
      'package_name': packageName,
      'is_rooted': isRooted,
      'is_emulator': isEmulator,
      'hooking_detected': hookingDetected,
      'is_debuggable': isDebuggable,
      'install_source': installSource.name,
      'platform_info': platformInfo?.toMap(),
      'timestamp': timestamp.millisecondsSinceEpoch,
    };
  }

  /// Check if device has any security concerns
  bool get hasSecurityConcerns =>
      isRooted || isEmulator || hookingDetected || isDebuggable;

  /// Check if device is from official store
  bool get isOfficialInstall =>
      installSource == InstallSource.playStore ||
      installSource == InstallSource.appStore ||
      installSource == InstallSource.testFlight;

  @override
  String toString() => 'DeviceSecurityInfo('
      'platform: $platform, '
      'rooted: $isRooted, '
      'emulator: $isEmulator, '
      'hooking: $hookingDetected'
      ')';
}

/// Install source detection
enum InstallSource {
  playStore,
  appStore,
  testFlight,
  sideloaded,
  adb,
  unknown;

  static InstallSource fromString(String? value) {
    return switch (value?.toLowerCase()) {
      'play_store' || 'com.android.vending' => InstallSource.playStore,
      'app_store' => InstallSource.appStore,
      'testflight' => InstallSource.testFlight,
      'sideloaded' => InstallSource.sideloaded,
      'adb' || 'com.android.shell' => InstallSource.adb,
      _ => InstallSource.unknown,
    };
  }
}

/// Platform-specific security information
sealed class PlatformSecurityInfo {
  const PlatformSecurityInfo();

  factory PlatformSecurityInfo.fromMap(
    Platform platform,
    Map<String, dynamic> map,
  ) {
    return switch (platform) {
      Platform.android => AndroidSecurityInfo.fromMap(map),
      Platform.ios => IosSecurityInfo.fromMap(map),
      Platform.unknown => throw ArgumentError('Unknown platform'),
    };
  }

  Map<String, dynamic> toMap();
}

/// Android-specific security information
final class AndroidSecurityInfo extends PlatformSecurityInfo {
  /// Security patch level
  final String? securityPatch;

  /// Build fingerprint
  final String? buildFingerprint;

  /// Whether bootloader is unlocked
  final bool bootloaderUnlocked;

  /// Whether running debug build
  final bool debugBuild;

  /// API level
  final int? apiLevel;

  /// ABI architecture
  final String? abi;

  /// Whether Play Protect is enabled
  final bool? playProtectEnabled;

  /// Signing certificate SHA-256
  final String? certificateSha256;

  /// Root detection details
  final List<String> rootIndicators;

  const AndroidSecurityInfo({
    this.securityPatch,
    this.buildFingerprint,
    this.bootloaderUnlocked = false,
    this.debugBuild = false,
    this.apiLevel,
    this.abi,
    this.playProtectEnabled,
    this.certificateSha256,
    this.rootIndicators = const [],
  });

  factory AndroidSecurityInfo.fromMap(Map<String, dynamic> map) {
    return AndroidSecurityInfo(
      securityPatch: map['security_patch'] as String?,
      buildFingerprint: map['build_fingerprint'] as String?,
      bootloaderUnlocked: map['bootloader_unlocked'] as bool? ?? false,
      debugBuild: map['debug_build'] as bool? ?? false,
      apiLevel: map['api_level'] as int?,
      abi: map['abi'] as String?,
      playProtectEnabled: map['play_protect_enabled'] as bool?,
      certificateSha256: map['certificate_sha256'] as String?,
      rootIndicators: List<String>.from(map['root_indicators'] as List? ?? []),
    );
  }

  @override
  Map<String, dynamic> toMap() {
    return {
      'security_patch': securityPatch,
      'build_fingerprint': buildFingerprint,
      'bootloader_unlocked': bootloaderUnlocked,
      'debug_build': debugBuild,
      'api_level': apiLevel,
      'abi': abi,
      'play_protect_enabled': playProtectEnabled,
      'certificate_sha256': certificateSha256,
      'root_indicators': rootIndicators,
    };
  }
}

/// iOS-specific security information
final class IosSecurityInfo extends PlatformSecurityInfo {
  /// System version
  final String? systemVersion;

  /// Machine identifier
  final String? machineId;

  /// Whether Secure Enclave is available
  final bool secureEnclaveAvailable;

  /// Whether passcode is set
  final bool? passcodeSet;

  /// Whether biometrics available
  final bool? biometricsAvailable;

  /// Jailbreak detection details
  final List<String> jailbreakIndicators;

  /// Whether code signature is valid
  final bool codeSignatureValid;

  const IosSecurityInfo({
    this.systemVersion,
    this.machineId,
    this.secureEnclaveAvailable = false,
    this.passcodeSet,
    this.biometricsAvailable,
    this.jailbreakIndicators = const [],
    this.codeSignatureValid = true,
  });

  factory IosSecurityInfo.fromMap(Map<String, dynamic> map) {
    return IosSecurityInfo(
      systemVersion: map['system_version'] as String?,
      machineId: map['machine_id'] as String?,
      secureEnclaveAvailable: map['secure_enclave_available'] as bool? ?? false,
      passcodeSet: map['passcode_set'] as bool?,
      biometricsAvailable: map['biometrics_available'] as bool?,
      jailbreakIndicators:
          List<String>.from(map['jailbreak_indicators'] as List? ?? []),
      codeSignatureValid: map['code_signature_valid'] as bool? ?? true,
    );
  }

  @override
  Map<String, dynamic> toMap() {
    return {
      'system_version': systemVersion,
      'machine_id': machineId,
      'secure_enclave_available': secureEnclaveAvailable,
      'passcode_set': passcodeSet,
      'biometrics_available': biometricsAvailable,
      'jailbreak_indicators': jailbreakIndicators,
      'code_signature_valid': codeSignatureValid,
    };
  }
}
