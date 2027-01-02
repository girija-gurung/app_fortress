/// Configuration for App Fortress security features
///
/// Use [SecurityConfig.development] for debug/testing builds (permissive).
/// Use [SecurityConfig.production] for release builds (strict security).
class SecurityConfig {
  /// Expected app signatures (SHA-256). On Android, the security checks block an
  /// app signed with any other certificate. Not used on iOS.
  final List<String> expectedSignatures;

  /// Allow app to run on rooted/jailbroken devices
  final bool allowRootedDevices;

  /// Allow app to run on emulators/simulators
  final bool allowEmulators;

  /// Allow app to run in debug mode
  final bool allowDebugMode;

  /// Block app if hooking framework is detected (Frida, Xposed, etc.)
  final bool blockOnHooking;

  /// Block app if debugger is attached
  final bool blockOnDebugger;

  /// Block app if proxy is detected
  final bool blockOnProxy;

  /// Block app if VPN is active
  final bool blockOnVpn;

  /// Block app if Android Developer Options are enabled
  final bool blockOnDeveloperOptions;

  /// Block app if Android USB debugging (ADB) is enabled
  final bool blockOnAdb;

  /// Block app if an untrusted Android accessibility service is enabled
  final bool blockOnUntrustedAccessibilityService;

  const SecurityConfig({
    this.expectedSignatures = const [],
    this.allowRootedDevices = false,
    this.allowEmulators = false,
    this.allowDebugMode = false,
    this.blockOnHooking = true,
    this.blockOnDebugger = true,
    this.blockOnProxy = true,
    this.blockOnVpn = false,
    this.blockOnDeveloperOptions = false,
    this.blockOnAdb = false,
    this.blockOnUntrustedAccessibilityService = false,
  });

  /// Development configuration - permissive for testing
  /// Pass custom [SecurityConfig] to override specific settings
  factory SecurityConfig.development([SecurityConfig? customConfig]) {
    return customConfig ??
        const SecurityConfig(
          allowRootedDevices: true,
          allowEmulators: true,
          allowDebugMode: true,
          blockOnHooking: false,
          blockOnDebugger: false,
          blockOnProxy: false,
          blockOnVpn: false,
          blockOnDeveloperOptions: false,
          blockOnAdb: false,
        );
  }

  /// Production configuration - strict security enforcement
  /// [expectedSignatures] - SHA-256 fingerprints of the certificates your app is
  /// installed with. For Google Play, that's the app signing key, not the upload key.
  factory SecurityConfig.production({
    required List<String> expectedSignatures,
    bool blockOnProxy = true,
    bool blockOnVpn = false,
    bool blockOnDeveloperOptions = false,
    bool blockOnAdb = false,
    bool blockOnUntrustedAccessibilityService = false,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures,
      allowRootedDevices: false, // Block rooted devices
      allowEmulators: false, // Block emulators
      allowDebugMode: false, // Block debug builds
      blockOnHooking: true, // Block Frida/Xposed
      blockOnDebugger: true, // Block debugger attachment
      blockOnProxy: blockOnProxy, // Block proxy/MITM tools
      blockOnVpn: blockOnVpn, // Optional: block VPN
      blockOnDeveloperOptions: blockOnDeveloperOptions,
      blockOnAdb: blockOnAdb,
      blockOnUntrustedAccessibilityService:
          blockOnUntrustedAccessibilityService,
    );
  }

  /// Banking/fintech preset - maximum hardening.
  ///
  /// Recommended for payment, wallet, and high-risk transaction flows.
  factory SecurityConfig.banking({
    required List<String> expectedSignatures,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures,
      allowRootedDevices: false,
      allowEmulators: false,
      allowDebugMode: false,
      blockOnHooking: true,
      blockOnDebugger: true,
      blockOnProxy: true,
      blockOnVpn: false,
      blockOnDeveloperOptions: false,
      blockOnAdb: true,
      blockOnUntrustedAccessibilityService: true,
    );
  }

  /// Consumer preset - balanced security with minimal user friction.
  factory SecurityConfig.consumer({
    required List<String> expectedSignatures,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures,
      allowRootedDevices: false,
      allowEmulators: true,
      allowDebugMode: false,
      blockOnHooking: true,
      blockOnDebugger: true,
      blockOnProxy: false,
      blockOnVpn: false,
      blockOnDeveloperOptions: false,
      blockOnAdb: false,
    );
  }

  /// Enterprise preset - strict controls suited for managed device fleets.
  factory SecurityConfig.enterprise({
    required List<String> expectedSignatures,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures,
      allowRootedDevices: false,
      allowEmulators: false,
      allowDebugMode: false,
      blockOnHooking: true,
      blockOnDebugger: true,
      blockOnProxy: true,
      blockOnVpn: true,
      blockOnDeveloperOptions: false,
      blockOnAdb: true,
      blockOnUntrustedAccessibilityService: true,
    );
  }

  SecurityConfig copyWith({
    List<String>? expectedSignatures,
    bool? allowRootedDevices,
    bool? allowEmulators,
    bool? allowDebugMode,
    bool? blockOnHooking,
    bool? blockOnDebugger,
    bool? blockOnProxy,
    bool? blockOnVpn,
    bool? blockOnDeveloperOptions,
    bool? blockOnAdb,
    bool? blockOnUntrustedAccessibilityService,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures ?? this.expectedSignatures,
      allowRootedDevices: allowRootedDevices ?? this.allowRootedDevices,
      allowEmulators: allowEmulators ?? this.allowEmulators,
      allowDebugMode: allowDebugMode ?? this.allowDebugMode,
      blockOnHooking: blockOnHooking ?? this.blockOnHooking,
      blockOnDebugger: blockOnDebugger ?? this.blockOnDebugger,
      blockOnProxy: blockOnProxy ?? this.blockOnProxy,
      blockOnVpn: blockOnVpn ?? this.blockOnVpn,
      blockOnDeveloperOptions:
          blockOnDeveloperOptions ?? this.blockOnDeveloperOptions,
      blockOnAdb: blockOnAdb ?? this.blockOnAdb,
      blockOnUntrustedAccessibilityService:
          blockOnUntrustedAccessibilityService ??
              this.blockOnUntrustedAccessibilityService,
    );
  }

  @override
  String toString() {
    return 'SecurityConfig('
        'allowRootedDevices: $allowRootedDevices, '
        'allowEmulators: $allowEmulators, '
        'allowDebugMode: $allowDebugMode, '
        'blockOnHooking: $blockOnHooking, '
        'blockOnDebugger: $blockOnDebugger, '
        'blockOnProxy: $blockOnProxy, '
        'blockOnVpn: $blockOnVpn, '
        'blockOnDeveloperOptions: $blockOnDeveloperOptions, '
        'blockOnAdb: $blockOnAdb, '
        'blockOnUntrustedAccessibilityService: '
        '$blockOnUntrustedAccessibilityService)';
  }
}
