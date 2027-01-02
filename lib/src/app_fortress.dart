import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform;

import 'app_fortress_platform_interface.dart';
import 'models/app_attest_key.dart';
import 'models/attestation_result.dart';
import 'models/device_security_info.dart';
import 'models/security_config.dart';
import 'models/security_status.dart';
import 'models/security_threat.dart';
import 'protection/screen_protection.dart';

/// Main entry point for App Fortress security features
///
/// Example:
/// ```dart
/// // Configure (call once at app start)
/// await AppFortress.configure(cloudProjectNumber: 123456789);
///
/// // Check security
/// final status = await AppFortress.runSecurityCheck();
/// if (!status.isSecure) {
///   // Handle security threat
/// }
///
/// // Get attestation token for server verification
/// final attestation = await AppFortress.requestAttestation(nonce: 'server-nonce');
/// ```
class AppFortress {
  AppFortress._();

  static AppFortressPlatform get _platform => AppFortressPlatform.instance;

  /// Current security configuration
  static SecurityConfig _config = const SecurityConfig();

  /// Get current config (for testing/debugging)
  static SecurityConfig get currentConfig => _config;

  /// Configure the plugin with your settings
  ///
  /// [cloudProjectNumber] - Google Cloud project number for Play Integrity (Android)
  /// [config] - Additional security configuration
  static Future<bool> configure({
    int? cloudProjectNumber,
    SecurityConfig? config,
  }) {
    // Store config for use in security checks
    _config = config ?? const SecurityConfig();

    return _platform.configure(
      cloudProjectNumber: cloudProjectNumber,
      config: config,
    );
  }

  /// Get platform version string
  static Future<String?> getPlatformVersion() {
    return _platform.getPlatformVersion();
  }

  /// Request attestation token from platform
  ///
  /// [nonce] - Server-generated nonce for replay protection
  /// Returns attestation token to send to your server for verification
  static Future<AttestationResult> requestAttestation({required String nonce}) {
    return _platform.requestAttestation(nonce: nonce);
  }

  /// Android only: gets Play Integrity ready, so that [requestIntegrityToken] is
  /// fast. Optional. Call it early, for example when the app starts.
  static Future<void> prepareIntegrityToken() {
    return _platform.prepareIntegrityToken();
  }

  /// Android only: a Play Integrity standard token for one request
  ///
  /// [requestHash] - Hash of the request, at most 500 bytes. Your server compares
  /// it with `requestDetails.requestHash`, so the token only works for that
  /// request.
  static Future<String> requestIntegrityToken({required String requestHash}) {
    return _platform.requestIntegrityToken(requestHash: requestHash);
  }

  /// iOS only: creates an App Attest key and has Apple attest it
  ///
  /// Do this once per installation. Send the result to your server, and save the
  /// key ID only after the server accepts it. This doesn't affect
  /// [requestAttestation], which keeps its own key.
  ///
  /// [challenge] - Server-generated challenge. Apple signs the SHA-256 of its
  /// UTF-8 text.
  static Future<AppAttestKey> createAppAttestKey({required String challenge}) {
    return _platform.createAppAttestKey(challenge: challenge);
  }

  /// iOS only: signs one request with a key from [createAppAttestKey]
  ///
  /// [clientDataHash] - SHA-256 of the request (32 bytes)
  /// Returns Apple's assertion object (base64). Throws [AttestationException]
  /// with code `INVALID_KEY` if the key no longer exists, for example after a
  /// reinstall: create a new one.
  static Future<String> signWithAppAttestKey({
    required String keyId,
    required Uint8List clientDataHash,
  }) {
    return _platform.signWithAppAttestKey(
      keyId: keyId,
      clientDataHash: clientDataHash,
    );
  }

  /// Get comprehensive device security information
  static Future<DeviceSecurityInfo> getDeviceSecurityInfo() {
    return _platform.getDeviceSecurityInfo();
  }

  /// Check if device is rooted (Android) or jailbroken (iOS)
  static Future<bool> isRooted() {
    return _platform.isRooted();
  }

  /// Check if running on emulator (Android) or simulator (iOS)
  static Future<bool> isEmulator() {
    return _platform.isEmulator();
  }

  /// Check if a debugger is attached
  static Future<bool> isDebuggerAttached() {
    return _platform.isDebuggerAttached();
  }

  /// Check if hooking framework (Frida, Xposed, etc.) is detected
  static Future<bool> isHookingDetected() {
    return _platform.isHookingDetected();
  }

  /// Verify app signature against expected values
  ///
  /// [expectedSignatures] - List of SHA-256 fingerprints (without colons)
  static Future<bool> verifySignature({
    required List<String> expectedSignatures,
  }) {
    return _platform.verifySignature(expectedSignatures: expectedSignatures);
  }

  /// Check if HTTP proxy is enabled on the device
  ///
  /// Returns true if a proxy is configured (potential MITM attack)
  static Future<bool> isProxyEnabled() {
    return _platform.isProxyEnabled();
  }

  /// Check if VPN connection is active
  ///
  /// Returns true if VPN is active
  static Future<bool> isVpnActive() {
    return _platform.isVpnActive();
  }

  /// Check if Android Developer Options are enabled.
  /// Always false on iOS.
  static Future<bool> isDeveloperOptionsEnabled() {
    return _platform.isDeveloperOptionsEnabled();
  }

  /// Check if Android USB debugging (ADB) is enabled.
  /// Always false on iOS.
  static Future<bool> isAdbEnabled() {
    return _platform.isAdbEnabled();
  }

  /// Enable screenshot and screen-recording protection.
  ///
  /// Android: uses FLAG_SECURE (prevents screenshots/recording).
  /// iOS: best effort. Leaves the app out of screenshots and recordings, and
  /// covers it while the screen is being recorded or mirrored.
  static Future<bool> enableScreenProtection() {
    return ScreenProtection.enableAppWide();
  }

  /// Disable screenshot and screen-recording protection.
  ///
  /// Returns false, and keeps protection on, while a `ScreenProtectionScope` is
  /// mounted. On Android the same applies while a PIN view is shown: protection
  /// then ends when that view closes.
  static Future<bool> disableScreenProtection() {
    return ScreenProtection.disableAppWide();
  }

  /// Protect the app from other apps that draw over it or read its screen.
  ///
  /// Android only:
  /// - hides other apps' overlays (Android 12+);
  /// - drops touches that pass through another app's window;
  /// - hides content from accessibility services that are not declared as
  ///   accessibility tools (Android 14+). Screen readers keep working.
  ///
  /// Returns whether all of it was applied: always false on iOS, where apps can't
  /// do any of this.
  static Future<bool> enableOverlayProtection() {
    return _platform.enableOverlayProtection();
  }

  /// Disable overlay protection. Always returns false on iOS.
  static Future<bool> disableOverlayProtection() {
    return _platform.disableOverlayProtection();
  }

  /// Package names of enabled Android accessibility services that are neither
  /// preinstalled nor installed from a trusted store.
  ///
  /// Malware uses such services to read the screen and tap for the user. Always
  /// empty on iOS.
  static Future<List<String>> getUntrustedAccessibilityServices() {
    return _platform.getUntrustedAccessibilityServices();
  }

  /// Quick security check (faster, less comprehensive)
  ///
  /// Checks root, emulator, debugger, hooking, proxy, VPN, developer options,
  /// ADB, untrusted accessibility services and the Android app signature
  /// Uses the configured [SecurityConfig] to determine blocking behavior
  static Future<SecurityStatus> quickSecurityCheck() async {
    final results = await Future.wait([
      isRooted(),
      isEmulator(),
      isDebuggerAttached(),
      isHookingDetected(),
      isProxyEnabled(),
      isVpnActive(),
      isDeveloperOptionsEnabled(),
      isAdbEnabled(),
      getUntrustedAccessibilityServices().then((s) => s.isNotEmpty),
    ]);

    final threats = <SecurityThreat>[];

    // Root detection - blocked unless allowRootedDevices is true
    if (results[0]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.rootDetected,
          severity: ThreatSeverity.high,
          message: 'Device root access detected',
          isBlocking: !_config.allowRootedDevices,
        ),
      );
    }

    // Emulator detection - blocked unless allowEmulators is true
    if (results[1]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.emulatorDetected,
          severity: ThreatSeverity.medium,
          message: 'Running on emulator/simulator',
          isBlocking: !_config.allowEmulators,
        ),
      );
    }

    // Debugger detection - blocked if blockOnDebugger is true
    if (results[2]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.debuggerDetected,
          severity: ThreatSeverity.critical,
          message: 'Debugger attached to process',
          isBlocking: _config.blockOnDebugger,
        ),
      );
    }

    // Hooking detection - blocked if blockOnHooking is true
    if (results[3]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.hookingDetected,
          severity: ThreatSeverity.critical,
          message: 'Hooking framework detected',
          isBlocking: _config.blockOnHooking,
        ),
      );
    }

    // Proxy detection - blocked if blockOnProxy is true
    if (results[4]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.proxyDetected,
          severity: ThreatSeverity.high,
          message: 'HTTP proxy is configured (potential MITM)',
          isBlocking: _config.blockOnProxy,
        ),
      );
    }

    // VPN detection - blocked if blockOnVpn is true
    if (results[5]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.vpnDetected,
          severity: ThreatSeverity.medium,
          message: 'VPN connection is active',
          isBlocking: _config.blockOnVpn,
        ),
      );
    }

    if (results[6]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.developerOptionsEnabled,
          severity: ThreatSeverity.medium,
          message: 'Developer options are enabled',
          isBlocking: _config.blockOnDeveloperOptions,
        ),
      );
    }

    if (results[7]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.adbEnabled,
          severity: ThreatSeverity.high,
          message: 'USB debugging (ADB) is enabled',
          isBlocking: _config.blockOnAdb,
        ),
      );
    }

    if (results[8]) {
      threats.add(
        SecurityThreat(
          code: ThreatCodes.untrustedAccessibilityService,
          severity: ThreatSeverity.high,
          message: 'Untrusted accessibility service is enabled',
          isBlocking: _config.blockOnUntrustedAccessibilityService,
        ),
      );
    }

    threats.addAll(await _checkSignature());

    return SecurityStatus(
      isSecure: !threats.any((t) => t.isBlocking),
      threats: threats,
      timestamp: DateTime.now(),
    );
  }

  /// Run comprehensive security check with config-aware blocking
  ///
  /// Returns [SecurityStatus] with threats filtered by config settings
  static Future<SecurityStatus> runSecurityCheck() async {
    final status = await _platform.runSecurityCheck();

    // Apply config to modify blocking behavior
    final adjustedThreats = status.threats.map((threat) {
      bool isBlocking = threat.isBlocking;

      // Adjust blocking based on config
      switch (threat.code) {
        case ThreatCodes.rootDetected:
        case ThreatCodes.jailbreakDetected:
        case 'ROOT':
        case 'JAILBREAK':
          isBlocking = !_config.allowRootedDevices;
          break;
        case ThreatCodes.emulatorDetected:
        case ThreatCodes.simulatorDetected:
        case 'EMULATOR':
        case 'SIMULATOR':
          isBlocking = !_config.allowEmulators;
          break;
        case ThreatCodes.debuggerDetected:
        case 'DEBUGGER':
          isBlocking = _config.blockOnDebugger;
          break;
        case ThreatCodes.hookingDetected:
        case 'HOOKING':
          isBlocking = _config.blockOnHooking;
          break;
        case ThreatCodes.proxyDetected:
        case 'PROXY':
          isBlocking = _config.blockOnProxy;
          break;
        case ThreatCodes.vpnDetected:
        case 'VPN':
          isBlocking = _config.blockOnVpn;
          break;
        case ThreatCodes.developerOptionsEnabled:
          isBlocking = _config.blockOnDeveloperOptions;
          break;
        case ThreatCodes.adbEnabled:
          isBlocking = _config.blockOnAdb;
          break;
        case ThreatCodes.untrustedAccessibilityService:
          isBlocking = _config.blockOnUntrustedAccessibilityService;
          break;
        case ThreatCodes.debugBuild:
        case 'DEBUGGABLE':
        case 'DEBUGGABLE_BUILD':
          isBlocking = !_config.allowDebugMode;
          break;
      }

      return SecurityThreat(
        code: threat.code,
        severity: threat.severity,
        message: threat.message,
        isBlocking: isBlocking,
      );
    }).toList()..addAll(await _checkSignature());

    return SecurityStatus(
      isSecure: !adjustedThreats.any((t) => t.isBlocking),
      threats: adjustedThreats,
      timestamp: status.timestamp,
    );
  }

  /// Android only: iOS can't compare fingerprints, so App Attest does this there.
  static Future<List<SecurityThreat>> _checkSignature() async {
    final expected = _config.expectedSignatures;
    if (defaultTargetPlatform != TargetPlatform.android ||
        expected.isEmpty ||
        await verifySignature(expectedSignatures: expected)) {
      return const [];
    }
    return const [
      SecurityThreat(
        code: ThreatCodes.signatureMismatch,
        severity: ThreatSeverity.critical,
        message: 'App signature does not match',
        isBlocking: true,
      ),
    ];
  }
}
