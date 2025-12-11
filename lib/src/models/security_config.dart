/// Configuration for App Fortress security features
class SecurityConfig {
  /// Expected app signatures (SHA-256, no colons)
  final List<String> expectedSignatures;

  /// Allow app to run on rooted/jailbroken devices
  final bool allowRootedDevices;

  /// Allow app to run on emulators/simulators
  final bool allowEmulators;

  /// Allow app to run in debug mode
  final bool allowDebugMode;

  /// Block app if hooking is detected
  final bool blockOnHooking;

  /// Block app if debugger is attached
  final bool blockOnDebugger;

  const SecurityConfig({
    this.expectedSignatures = const [],
    this.allowRootedDevices = false,
    this.allowEmulators = false,
    this.allowDebugMode = false,
    this.blockOnHooking = true,
    this.blockOnDebugger = true,
  });

  /// Development configuration - permissive
  factory SecurityConfig.development() {
    return const SecurityConfig(
      allowRootedDevices: true,
      allowEmulators: true,
      allowDebugMode: true,
      blockOnHooking: false,
      blockOnDebugger: false,
    );
  }

  /// Production configuration - strict
  factory SecurityConfig.production({
    required List<String> expectedSignatures,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures,
      allowRootedDevices: false,
      allowEmulators: false,
      allowDebugMode: false,
      blockOnHooking: true,
      blockOnDebugger: true,
    );
  }

  SecurityConfig copyWith({
    List<String>? expectedSignatures,
    bool? allowRootedDevices,
    bool? allowEmulators,
    bool? allowDebugMode,
    bool? blockOnHooking,
    bool? blockOnDebugger,
  }) {
    return SecurityConfig(
      expectedSignatures: expectedSignatures ?? this.expectedSignatures,
      allowRootedDevices: allowRootedDevices ?? this.allowRootedDevices,
      allowEmulators: allowEmulators ?? this.allowEmulators,
      allowDebugMode: allowDebugMode ?? this.allowDebugMode,
      blockOnHooking: blockOnHooking ?? this.blockOnHooking,
      blockOnDebugger: blockOnDebugger ?? this.blockOnDebugger,
    );
  }
}
