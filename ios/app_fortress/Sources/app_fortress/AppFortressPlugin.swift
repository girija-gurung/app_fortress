import Flutter
import UIKit
import DeviceCheck
import CryptoKit
import Security
import MachO
import CommonCrypto
import SystemConfiguration
import Network
import Darwin

// Define EXC_MASK_ALL for iOS compatibility
// EXC_MASK_ALL typically means all exception types
// Using -1 (all bits set) cast to unsigned then to exception_mask_t
private let EXC_MASK_ALL: exception_mask_t = exception_mask_t(truncatingIfNeeded: UInt32.max)

/// App Fortress iOS Plugin
///
/// Features:
/// - App Attest API attestation
/// - Jailbreak detection (multi-layer)
/// - Simulator detection
/// - Hooking detection (Frida, etc.)
/// - Debugger detection
/// - Code signature verification
public class AppFortressPlugin: NSObject, FlutterPlugin {

    private static let channelName = "com.app.fortress/security"
    private var attestKeyId: String?
    private let keyIdKey = "com.app.fortress.attestKeyId"
    private var isScreenProtectionEnabled = false
    private var captureMaskWindow: UIWindow?
    private var screenshotObserver: NSObjectProtocol?
    private var captureObserver: NSObjectProtocol?
    private var activeObserver: NSObjectProtocol?
    private var secureField: UITextField?
    private weak var securedWindow: UIWindow?
    private weak var securedWindowParent: CALayer?
    private var cleanImages = Set<UnsafePointer<mach_header>>()

    deinit {
        unregisterScreenProtectionObservers()
    }

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(
            name: channelName,
            binaryMessenger: registrar.messenger()
        )
        let instance = AppFortressPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
        PinChannel.register(with: registrar)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "configure":
            result(true)

        case "requestAttestation":
            guard let args = call.arguments as? [String: Any],
                  let nonce = args["nonce"] as? String else {
                result(FlutterError(code: "INVALID_ARGUMENT", message: "Nonce is required", details: nil))
                return
            }
            requestAttestation(nonce: nonce, result: result)

        case "createAppAttestKey":
            guard let args = call.arguments as? [String: Any],
                  let challenge = args["challenge"] as? String else {
                result(FlutterError(code: "INVALID_ARGUMENT", message: "Challenge is required", details: nil))
                return
            }
            createAppAttestKey(challenge: challenge, result: result)

        case "signWithAppAttestKey":
            guard let args = call.arguments as? [String: Any],
                  let keyId = args["keyId"] as? String,
                  let hash = (args["clientDataHash"] as? FlutterStandardTypedData)?.data,
                  hash.count == Int(CC_SHA256_DIGEST_LENGTH) else {
                result(FlutterError(code: "INVALID_ARGUMENT", message: "Key ID and a 32-byte hash are required", details: nil))
                return
            }
            signWithAppAttestKey(keyId: keyId, clientDataHash: hash, result: result)

        case "getDeviceSecurityInfo":
            getDeviceSecurityInfo(result: result)

        case "isRooted":
            result(isJailbroken())

        case "isEmulator":
            result(isSimulator())

        case "isDebuggerAttached":
            result(isDebuggerAttached())

        case "isHookingDetected":
            result(isHookingDetected())

        case "verifySignature":
            let args = call.arguments as? [String: Any]
            let expectedSignatures = args?["expectedSignatures"] as? [String] ?? []
            if !expectedSignatures.isEmpty {
                result(
                    FlutterError(
                        code: "UNSUPPORTED",
                        message: "iOS explicit signature fingerprint comparison is unsupported. Use App Attest + server-side verification.",
                        details: nil
                    )
                )
            } else {
                result(verifyCodeSignature())
            }

        case "runFullSecurityCheck":
            runFullSecurityCheck(result: result)

        case "getPlatformVersion":
            result("iOS \(UIDevice.current.systemVersion)")

        case "isProxyEnabled":
            result(isProxyEnabled())

        case "isVpnActive":
            result(isVpnActive())

        case "isDeveloperOptionsEnabled":
            result(false)

        case "isAdbEnabled":
            result(false)

        case "enableScreenProtection":
            result(enableScreenProtection())

        case "disableScreenProtection":
            result(disableScreenProtection())

        // iOS apps can't draw over each other or read each other's screen.
        case "enableOverlayProtection", "disableOverlayProtection":
            result(false)

        case "getUntrustedAccessibilityServices":
            result([String]())

        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func enableScreenProtection() -> Bool {
        isScreenProtectionEnabled = true
        registerScreenProtectionObserversIfNeeded()
        applySecureLayer()
        applyCaptureMaskIfNeeded()
        return true
    }

    private func disableScreenProtection() -> Bool {
        isScreenProtectionEnabled = false
        unregisterScreenProtectionObservers()
        removeSecureLayer()
        hideCaptureMask()
        return true
    }

    /// iOS leaves secure text fields out of screenshots and recordings. No public
    /// API does that for a whole window, so the window's layer is moved inside the
    /// field's secure layer. If a future iOS changes that layer, the window is left
    /// alone and only the capture mask protects it.
    private func applySecureLayer() {
        // The app's window was replaced, for example when iOS reconnects its scene.
        if secureField != nil, securedWindow?.windowScene == nil {
            removeSecureLayer()
        }
        guard secureField == nil,
              let window = appWindow(),
              let parent = window.layer.superlayer else { return }

        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.layoutIfNeeded()
        guard let secureLayer = field.subviews.first(where: {
            String(describing: type(of: $0)).contains("CanvasView")
        })?.layer else { return }

        parent.addSublayer(field.layer)
        secureLayer.addSublayer(window.layer)
        secureField = field
        securedWindow = window
        securedWindowParent = parent
    }

    private func removeSecureLayer() {
        if let window = securedWindow, let parent = securedWindowParent {
            parent.addSublayer(window.layer)
        }
        secureField?.layer.removeFromSuperlayer()
        secureField = nil
    }

    private func appWindow() -> UIWindow? {
        let windows = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .filter { $0 !== captureMaskWindow }
        return windows.first { $0.rootViewController is FlutterViewController }
            ?? windows.first { $0.isKeyWindow }
    }

    private func registerScreenProtectionObserversIfNeeded() {
        if captureObserver == nil {
            captureObserver = NotificationCenter.default.addObserver(
                forName: UIScreen.capturedDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                self?.applyCaptureMaskIfNeeded()
            }
        }

        // The window may not exist yet if protection is enabled before runApp().
        if activeObserver == nil {
            activeObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.didBecomeActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                self?.applySecureLayer()
            }
        }

        if screenshotObserver == nil {
            screenshotObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.userDidTakeScreenshotNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                guard let self = self, self.isScreenProtectionEnabled else { return }
                self.showCaptureMask()
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                    self.applyCaptureMaskIfNeeded()
                }
            }
        }
    }

    private func unregisterScreenProtectionObservers() {
        if let observer = captureObserver {
            NotificationCenter.default.removeObserver(observer)
            captureObserver = nil
        }
        if let observer = screenshotObserver {
            NotificationCenter.default.removeObserver(observer)
            screenshotObserver = nil
        }
        if let observer = activeObserver {
            NotificationCenter.default.removeObserver(observer)
            activeObserver = nil
        }
    }

    private func applyCaptureMaskIfNeeded() {
        guard isScreenProtectionEnabled else {
            hideCaptureMask()
            return
        }
        if UIScreen.main.isCaptured {
            showCaptureMask()
        } else {
            hideCaptureMask()
        }
    }

    private func showCaptureMask() {
        if captureMaskWindow != nil { return }
        guard let targetWindowScene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive }) else {
            return
        }

        let window = UIWindow(windowScene: targetWindowScene)
        let controller = UIViewController()
        controller.view.backgroundColor = .black

        let label = UILabel()
        label.text = "Screen protection enabled"
        label.textColor = .white
        label.font = UIFont.systemFont(ofSize: 16, weight: .medium)
        label.translatesAutoresizingMaskIntoConstraints = false
        controller.view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: controller.view.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: controller.view.centerYAnchor)
        ])

        window.rootViewController = controller
        window.windowLevel = .alert + 1
        window.frame = targetWindowScene.coordinateSpace.bounds
        window.isHidden = false
        captureMaskWindow = window
    }

    private func hideCaptureMask() {
        captureMaskWindow?.isHidden = true
        captureMaskWindow = nil
    }

    // MARK: - App Attest

    private func createAppAttestKey(challenge: String, result: @escaping FlutterResult) {
        guard #available(iOS 14.0, *), DCAppAttestService.shared.isSupported,
              let clientDataHash = createClientDataHash(nonce: challenge) else {
            result(FlutterError(code: "SERVICE_UNAVAILABLE", message: "App Attest not supported", details: nil))
            return
        }
        let service = DCAppAttestService.shared
        service.generateKey { keyId, error in
            guard let keyId = keyId else {
                DispatchQueue.main.async { result(Self.appAttestError(error)) }
                return
            }
            service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, error in
                DispatchQueue.main.async {
                    guard let attestation = attestation else {
                        result(Self.appAttestError(error))
                        return
                    }
                    result(["keyId": keyId, "attestation": attestation.base64EncodedString()])
                }
            }
        }
    }

    private func signWithAppAttestKey(keyId: String, clientDataHash: Data, result: @escaping FlutterResult) {
        guard #available(iOS 14.0, *), DCAppAttestService.shared.isSupported else {
            result(FlutterError(code: "SERVICE_UNAVAILABLE", message: "App Attest not supported", details: nil))
            return
        }
        DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
            DispatchQueue.main.async {
                result(assertion?.base64EncodedString() ?? Self.appAttestError(error))
            }
        }
    }

    @available(iOS 14.0, *)
    private static func appAttestError(_ error: Error?) -> FlutterError {
        let code: String
        switch (error as? DCError)?.code {
        case .invalidKey: code = "INVALID_KEY"
        case .serverUnavailable: code = "SERVER_UNAVAILABLE"
        default: code = "ATTESTATION_FAILED"
        }
        return FlutterError(code: code, message: error?.localizedDescription ?? "No result", details: nil)
    }

    private func requestAttestation(nonce: String, result: @escaping FlutterResult) {
        guard #available(iOS 14.0, *) else {
            result(FlutterError(code: "SERVICE_UNAVAILABLE", message: "App Attest requires iOS 14+", details: nil))
            return
        }

        let service = DCAppAttestService.shared

        guard service.isSupported else {
            result(FlutterError(code: "SERVICE_UNAVAILABLE", message: "App Attest not supported", details: nil))
            return
        }

        if let existingKeyId = loadKeyId() {
            generateAssertion(keyId: existingKeyId, nonce: nonce, result: result)
        } else {
            generateKeyAndAttest(nonce: nonce, result: result)
        }
    }

    @available(iOS 14.0, *)
    private func generateKeyAndAttest(nonce: String, result: @escaping FlutterResult) {
        let service = DCAppAttestService.shared

        service.generateKey { [weak self] keyId, error in
            guard let self = self else { return }

            if let error = error {
                DispatchQueue.main.async {
                    result(FlutterError(code: "KEY_GENERATION_FAILED", message: error.localizedDescription, details: nil))
                }
                return
            }

            guard let keyId = keyId,
                  let clientDataHash = self.createClientDataHash(nonce: nonce) else {
                DispatchQueue.main.async {
                    result(FlutterError(code: "HASH_FAILED", message: "Failed to create hash", details: nil))
                }
                return
            }

            service.attestKey(keyId, clientDataHash: clientDataHash) { [weak self] attestation, error in
                DispatchQueue.main.async {
                    if let error = error {
                        result(FlutterError(code: "ATTESTATION_FAILED", message: error.localizedDescription, details: nil))
                        return
                    }

                    guard let attestation = attestation else {
                        result(FlutterError(code: "ATTESTATION_FAILED", message: "No attestation", details: nil))
                        return
                    }

                    self?.saveKeyId(keyId)

                    let resultMap: [String: Any?] = [
                        "token": attestation.base64EncodedString(),
                        "platform": "ios",
                        "keyId": keyId,
                        "timestamp": Int(Date().timeIntervalSince1970 * 1000),
                        "metadata": [
                            "bundleId": Bundle.main.bundleIdentifier ?? "",
                            "isAttestation": true
                        ]
                    ]
                    result(resultMap)
                }
            }
        }
    }

    @available(iOS 14.0, *)
    private func generateAssertion(keyId: String, nonce: String, result: @escaping FlutterResult) {
        let service = DCAppAttestService.shared

        guard let clientDataHash = createClientDataHash(nonce: nonce) else {
            result(FlutterError(code: "HASH_FAILED", message: "Failed to create hash", details: nil))
            return
        }

        service.generateAssertion(keyId, clientDataHash: clientDataHash) { [weak self] assertion, error in
            DispatchQueue.main.async {
                if error != nil {
                    self?.clearKeyId()
                    self?.generateKeyAndAttest(nonce: nonce, result: result)
                    return
                }

                guard let assertion = assertion else {
                    result(FlutterError(code: "ASSERTION_FAILED", message: "No assertion", details: nil))
                    return
                }

                let resultMap: [String: Any?] = [
                    "token": assertion.base64EncodedString(),
                    "platform": "ios",
                    "keyId": keyId,
                    "timestamp": Int(Date().timeIntervalSince1970 * 1000),
                    "metadata": [
                        "bundleId": Bundle.main.bundleIdentifier ?? "",
                        "isAttestation": false
                    ]
                ]
                result(resultMap)
            }
        }
    }

    private func createClientDataHash(nonce: String) -> Data? {
        guard let nonceData = nonce.data(using: .utf8) else { return nil }
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        nonceData.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(nonceData.count), &hash)
        }
        return Data(hash)
    }

    private func saveKeyId(_ keyId: String) {
        UserDefaults.standard.set(keyId, forKey: keyIdKey)
        attestKeyId = keyId
    }

    private func loadKeyId() -> String? {
        if let cached = attestKeyId { return cached }
        let saved = UserDefaults.standard.string(forKey: keyIdKey)
        attestKeyId = saved
        return saved
    }

    private func clearKeyId() {
        UserDefaults.standard.removeObject(forKey: keyIdKey)
        attestKeyId = nil
    }

    // MARK: - Device Security Info

    private func getDeviceSecurityInfo(result: @escaping FlutterResult) {
        var threats: [[String: Any]] = []

        if isJailbroken() {
            threats.append(["code": "JAILBREAK_DETECTED", "severity": "high", "message": "Device is jailbroken"])
        }
        if isSimulator() {
            threats.append(["code": "SIMULATOR_DETECTED", "severity": "medium", "message": "Running on simulator"])
        }
        if isDebuggerAttached() {
            threats.append(["code": "DEBUGGER_DETECTED", "severity": "critical", "message": "Debugger attached"])
        }
        if isHookingDetected() {
            threats.append(["code": "HOOKING_DETECTED", "severity": "critical", "message": "Hooking framework detected"])
        }
        if isProxyEnabled() {
            threats.append(["code": "PROXY_DETECTED", "severity": "high", "message": "HTTP proxy is configured"])
        }
        if isVpnActive() {
            threats.append(["code": "VPN_DETECTED", "severity": "medium", "message": "VPN connection is active"])
        }

        let deviceInfo: [String: Any?] = [
            "platform": "ios",
            "model": getDeviceModel(),
            "manufacturer": "Apple",
            "osVersion": UIDevice.current.systemVersion,
            "appVersion": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
            "appVersionCode": (Bundle.main.infoDictionary?["CFBundleVersion"] as? String).flatMap { Int($0) },
            "packageName": Bundle.main.bundleIdentifier,
            "isRooted": isJailbroken(),
            "isEmulator": isSimulator(),
            "isDebuggerAttached": isDebuggerAttached(),
            "isHookingDetected": isHookingDetected(),
            "isDebuggable": isDebugBuild(),
            "installSource": getInstallSource(),
            "isProxyEnabled": isProxyEnabled(),
            "isVpnActive": isVpnActive(),
            "isDeveloperOptionsEnabled": false,
            "isAdbEnabled": false,
            "threats": threats,
            "timestamp": Int(Date().timeIntervalSince1970 * 1000)
        ]

        result(deviceInfo)
    }

    // MARK: - Jailbreak Detection

    func isJailbroken() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return checkJailbreakFiles() ||
            checkJailbreakApps() ||
            checkWritablePaths() ||
            checkSymbolicLinks() ||
            checkDynamicLibraries()
        #endif
    }

    private func checkJailbreakFiles() -> Bool {
        let paths = [
            "/Applications/Cydia.app", "/Applications/Sileo.app",
            "/Applications/Zebra.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/bin/bash", "/bin/sh", "/etc/apt", "/etc/ssh/sshd_config",
            "/private/var/lib/apt", "/private/var/lib/cydia",
            "/private/var/stash", "/usr/bin/sshd", "/usr/sbin/sshd",
            "/var/cache/apt", "/var/lib/apt", "/var/lib/cydia"
        ]
        return paths.contains { FileManager.default.fileExists(atPath: $0) }
    }

    private func checkJailbreakApps() -> Bool {
        let apps = ["cydia://", "sileo://", "zbra://", "filza://"]
        return apps.contains { URL(string: $0).flatMap { UIApplication.shared.canOpenURL($0) } ?? false }
    }

    private func checkWritablePaths() -> Bool {
        let testPath = "/private/jailbreak_test_\(UUID().uuidString)"
        do {
            try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
            try FileManager.default.removeItem(atPath: testPath)
            return true
        } catch {
            return false
        }
    }

    private func checkSymbolicLinks() -> Bool {
        let paths = ["/var/lib/undecimus/apt", "/Applications", "/Library/Ringtones"]
        for path in paths {
            var s = stat()
            if lstat(path, &s) == 0 && (s.st_mode & S_IFLNK) == S_IFLNK {
                return true
            }
        }
        return false
    }

    private func checkDynamicLibraries() -> Bool {
        let suspicious = ["SubstrateLoader", "MobileSubstrate", "TweakInject", "CydiaSubstrate", "libhooker", "Substitute"]
        for i in 0..<_dyld_image_count() {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName)
            if suspicious.contains(where: { name.lowercased().contains($0.lowercased()) }) {
                return true
            }
        }
        return false
    }

    // MARK: - Simulator Detection

    func isSimulator() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    // MARK: - Debugger Detection

    func isDebuggerAttached() -> Bool {
        return checkSysctl() || checkExceptionPorts()
    }

    private func checkSysctl() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard result == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    private func checkExceptionPorts() -> Bool {
        var count: mach_msg_type_number_t = 0
        var masks = [exception_mask_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var ports = [mach_port_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var behaviors = [exception_behavior_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var flavors = [thread_state_flavor_t](repeating: 0, count: Int(EXC_TYPES_COUNT))

        let excMask: exception_mask_t = EXC_MASK_ALL
        let result = withUnsafeMutablePointer(to: &count) { countPtr in
            masks.withUnsafeMutableBufferPointer { masksPtr in
                ports.withUnsafeMutableBufferPointer { portsPtr in
                    behaviors.withUnsafeMutableBufferPointer { behaviorsPtr in
                        flavors.withUnsafeMutableBufferPointer { flavorsPtr in
                            task_get_exception_ports(mach_task_self_, excMask,
                                                     masksPtr.baseAddress!, countPtr, portsPtr.baseAddress!,
                                                     behaviorsPtr.baseAddress!, flavorsPtr.baseAddress!)
                        }
                    }
                }
            }
        }

        guard result == KERN_SUCCESS else { return false }
        for i in 0..<Int(count) {
            if ports[i] != 0 && ports[i] != mach_task_self_ { return true }
        }
        return false
    }

    // MARK: - Hooking Detection

    func isHookingDetected() -> Bool {
        return checkFrida() || checkSuspiciousLibraries() || checkFridaThreads() || checkFridaCode()
    }

    /// Finds Frida's code in the app's libraries, even if its library was renamed.
    /// System libraries are skipped, and each clean library is scanned only once.
    private func checkFridaCode() -> Bool {
        // Built at runtime, so that this plugin's own code doesn't match.
        let marker = Array(["frida", "rpc"].joined(separator: ":").utf8)
        let inSharedCache: UInt32 = 0x8000_0000 // MH_DYLIB_IN_CACHE

        for i in 0..<_dyld_image_count() {
            guard let header = _dyld_get_image_header(i),
                  header.pointee.magic == MH_MAGIC_64,
                  header.pointee.flags & inSharedCache == 0,
                  !cleanImages.contains(header) else { continue }

            let found = header.withMemoryRebound(to: mach_header_64.self, capacity: 1) { header64 in
                ["__const", "__cstring"].contains { section in
                    var size: UInt = 0
                    guard let data = getsectiondata(header64, "__TEXT", section, &size) else { return false }
                    return memmem(data, Int(size), marker, marker.count) != nil
                }
            }
            if found { return true }
            cleanImages.insert(header)
        }
        return false
    }

    /// Finds the thread that runs Frida scripts. Frida injected from outside the app
    /// is not listed as a library.
    private func checkFridaThreads() -> Bool {
        var threads: thread_act_array_t?
        var count: mach_msg_type_number_t = 0
        guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads = threads else {
            return false
        }
        defer {
            for i in 0..<Int(count) { mach_port_deallocate(mach_task_self_, threads[i]) }
            vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: threads)),
                          vm_size_t(Int(count) * MemoryLayout<thread_t>.stride))
        }

        return (0..<Int(count)).contains { i in
            guard let thread = pthread_from_mach_thread_np(threads[i]) else { return false }
            var name = [CChar](repeating: 0, count: 64)
            guard pthread_getname_np(thread, &name, name.count) == 0 else { return false }
            let value = String(cString: name)
            return value.hasPrefix("gum-js-loop") || value.hasPrefix("frida")
        }
    }

    private func checkFrida() -> Bool {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(27042).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        close(sock)
        return result == 0
    }

    private func checkSuspiciousLibraries() -> Bool {
        let suspicious = ["frida", "cycript", "ssl_kill"]
        for i in 0..<_dyld_image_count() {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName).lowercased()
            if suspicious.contains(where: { name.contains($0) }) { return true }
        }
        return false
    }

    // MARK: - Code Signature

    func verifyCodeSignature() -> Bool {
        // On iOS, if the app is running, it's already code-signed by the system
        // iOS requires all apps to be signed, so if we're running, the signature is valid
        // We can verify by checking if the bundle exists and has proper structure
        guard Bundle.main.bundleIdentifier != nil,
              Bundle.main.executableURL != nil else {
            return false
        }
        return true
    }

    // MARK: - Utility

    private func getDeviceModel() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let machineMirror = Mirror(reflecting: systemInfo.machine)
        return machineMirror.children.reduce("") { identifier, element in
            guard let value = element.value as? Int8, value != 0 else { return identifier }
            return identifier + String(UnicodeScalar(UInt8(value)))
        }
    }

    private func isDebugBuild() -> Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    private func getInstallSource() -> String {
        #if targetEnvironment(simulator)
        return "sideloaded"
        #else
        let profile = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
        return Self.installSource(
            hasProfile: profile != nil,
            profile: profile.flatMap { try? Data(contentsOf: $0) },
            receiptName: Bundle.main.appStoreReceiptURL?.lastPathComponent
        )
        #endif
    }

    /// Doesn't look for the receipt file: a TestFlight install may have none.
    static func installSource(hasProfile: Bool, profile: Data?, receiptName: String?) -> String {
        if hasProfile {
            // Development, ad hoc, enterprise or TestFlight, never the App Store.
            return profile.map(isTestFlightProfile) == true ? "testflight" : "sideloaded"
        }
        guard let receiptName = receiptName else { return "sideloaded" }
        return receiptName == "sandboxReceipt" ? "testflight" : "appstore"
    }

    /// TestFlight signs builds again with a certificate that only Apple has.
    private static func isTestFlightProfile(_ profile: Data) -> Bool {
        // The profile is a signed file with a plist inside.
        guard let start = profile.range(of: Data("<?xml".utf8)),
              let end = profile.range(of: Data("</plist>".utf8), in: start.lowerBound..<profile.endIndex),
              let plist = try? PropertyListSerialization.propertyList(
                  from: profile.subdata(in: start.lowerBound..<end.upperBound), format: nil
              ) as? [String: Any],
              let certificates = plist["DeveloperCertificates"] as? [Data] else { return false }
        let name = Data("TestFlight Beta Distribution".utf8)
        return certificates.contains { $0.range(of: name) != nil }
    }

    private func runFullSecurityCheck(result: @escaping FlutterResult) {
        var threats: [[String: Any]] = []

        if isJailbroken() {
            threats.append(["code": "JAILBREAK_DETECTED", "severity": "high", "blocking": true])
        }
        if isSimulator() {
            threats.append(["code": "SIMULATOR_DETECTED", "severity": "medium", "blocking": false])
        }
        if isDebuggerAttached() {
            threats.append(["code": "DEBUGGER_DETECTED", "severity": "critical", "blocking": true])
        }
        if isHookingDetected() {
            threats.append(["code": "HOOKING_DETECTED", "severity": "critical", "blocking": true])
        }
        if isProxyEnabled() {
            threats.append(["code": "PROXY_DETECTED", "severity": "high", "blocking": true])
        }
        if isVpnActive() {
            threats.append(["code": "VPN_DETECTED", "severity": "medium", "blocking": false])
        }

        let isSecure = !threats.contains { $0["blocking"] as? Bool == true }

        result([
                   "isSecure": isSecure,
                   "threats": threats,
                   "timestamp": Int(Date().timeIntervalSince1970 * 1000)
               ])
    }

    // MARK: - Proxy Detection

    /// Check if HTTP proxy is configured
    func isProxyEnabled() -> Bool {
        return checkCFNetworkProxy() || checkSystemProxy() || checkProxyAppsInstalled()
    }

    /// Check if known proxy/MITM apps are installed via URL schemes
    /// NOTE: This is easily bypassed - apps can omit URL schemes to avoid detection
    /// Consider this a basic heuristic, not a comprehensive solution
    private func checkProxyAppsInstalled() -> Bool {
        let proxySchemes = [
            "charles://",           // Charles Proxy
            "proxyman://",          // Proxyman
            "httpcatcher://",       // HTTP Catcher
            "surge://",             // Surge (proxy client)
            "quantumult://",        // Quantumult
            "shadowrocket://",      // Shadowrocket
            "potatso://",           // Potatso
            "loon://",              // Loon
            "stash://",             // Stash
            "thor://",              // Thor HTTP Sniffer
        ]

        for scheme in proxySchemes {
            if let url = URL(string: scheme), UIApplication.shared.canOpenURL(url) {
                return true
            }
        }
        return false
    }

    private func checkCFNetworkProxy() -> Bool {
        guard let proxySettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return false
        }

        // Check HTTP Proxy
        if let httpProxy = proxySettings[kCFNetworkProxiesHTTPProxy as String] as? String,
           !httpProxy.isEmpty {
            return true
        }

        // Check HTTPS Proxy
        if let httpsProxy = proxySettings["HTTPSProxy"] as? String,
           !httpsProxy.isEmpty {
            return true
        }

        // Check SOCKS Proxy
        if let socksProxy = proxySettings["SOCKSProxy"] as? String,
           !socksProxy.isEmpty {
            return true
        }

        // Check if proxy is enabled
        if let httpEnabled = proxySettings[kCFNetworkProxiesHTTPEnable as String] as? Int,
           httpEnabled == 1 {
            return true
        }

        return false
    }

    private func checkSystemProxy() -> Bool {
        // Check environment variables for proxy settings
        let proxyEnvVars = ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        for envVar in proxyEnvVars {
            if let value = getenv(envVar), String(cString: value).count > 0 {
                return true
            }
        }
        return false
    }

    // MARK: - VPN Detection (SECURITY HARDENED)

    /// VPN apps run on utun, but so do iOS system services, so an active utun
    /// alone proves nothing. The scoped network settings are what tell them
    /// apart: a tunnel is listed there once a VPN routes traffic through it.
    ///
    /// This is a heuristic: combine it with server-side validation if needed.
    func isVpnActive() -> Bool {
        let carrierTunnels = carrierTunnelNames()
        let result = checkVpnNetworkInterfaces(ignoring: carrierTunnels)
            || checkVpnScopedInterfaces(ignoring: carrierTunnels)

        #if DEBUG
        NSLog("[VPN Detection] Result: \(result), carrier tunnels: \(carrierTunnels)")
        #endif

        return result
    }

    /// Wi-Fi calling and VoLTE use ipsec tunnels that carry the cellular (pdp_ip)
    /// address. They belong to the carrier, so they are not a user VPN.
    private func carrierTunnelNames() -> Set<String> {
        var addrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrs) == 0 else { return [] }
        defer { freeifaddrs(addrs) }

        var cellular = Set<String>()
        var tunnels: [(name: String, address: String)] = []
        for interface in sequence(first: addrs, next: { $0?.pointee.ifa_next }) {
            guard let interface = interface else { break }
            let name = String(cString: interface.pointee.ifa_name)
            guard let address = numericAddress(of: interface) else { continue }
            if name.hasPrefix("pdp_ip") {
                cellular.insert(address)
            } else if name.hasPrefix("ipsec") {
                tunnels.append((name, address))
            }
        }
        return Set(tunnels.filter { cellular.contains($0.address) }.map { $0.name })
    }

    private func numericAddress(of interface: UnsafeMutablePointer<ifaddrs>) -> String? {
        guard let addr = interface.pointee.ifa_addr,
              [AF_INET, AF_INET6].contains(Int32(addr.pointee.sa_family)) else { return nil }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count),
                          nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return String(cString: host)
    }

    /// Check network interfaces for VPN indicators
    /// Looks for utun (user-space tunnel) and ipsec interfaces
    private func checkVpnNetworkInterfaces(ignoring ignored: Set<String>) -> Bool {
        var addrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrs) == 0 else { return false }
        defer { freeifaddrs(addrs) }

        var cursor = addrs

        #if DEBUG
        var allInterfaces: [(name: String, hasIP: Bool, ipInfo: String)] = []
        NSLog("========== VPN DETECTION STARTED ==========")
        #endif

        while cursor != nil {
            defer { cursor = cursor?.pointee.ifa_next }
            guard let interface = cursor else { continue }

            let name = String(cString: interface.pointee.ifa_name)
            let flags = Int32(interface.pointee.ifa_flags)

            // LOG ALL INTERFACES FOR DEBUGGING (not just tunnel interfaces)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0

            #if DEBUG
            let ipInfo = getIPAddressInfo(interface: interface)
            NSLog("[VPN Debug] ALL INTERFACES: \(name), UP: \(isUp), RUNNING: \(isRunning), IP: \(ipInfo)")

            if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") || name.hasPrefix("tap") {
                allInterfaces.append((name: name, hasIP: ipInfo != "none", ipInfo: ipInfo))
                NSLog("[VPN Debug] TUNNEL Interface: \(name), UP: \(isUp), RUNNING: \(isRunning), IP: \(ipInfo)")
            }
            #endif

            // Only check interfaces that are UP and RUNNING
            guard isUp && isRunning && !ignored.contains(name) else { continue }

            // IMPORTANT:
            // utun interfaces are heavily used by iOS system networking features
            // (Private Relay, DNS, Network Extension internals). Treating utun as
            // VPN causes persistent false positives on real devices.
            //
            // To keep production behavior stable, we do NOT classify utun alone as VPN.
            // Detection relies on stricter interface families (ipsec/ppp/tap) below.
            if name.hasPrefix("utun") {
                #if DEBUG
                NSLog("[VPN Detection] ⏭️ SKIPPED \(name) - utun ignored to avoid false positives")
                #endif
                continue
            }

            // Check ipsec interfaces (legacy IKEv2, less common but still used)
            if name.hasPrefix("ipsec") {
                let suffix = String(name.dropFirst("ipsec".count))
                guard let interfaceNum = Int(suffix), interfaceNum >= 1 else {
                    #if DEBUG
                    NSLog("[VPN Detection] ipsec interface skipped (index < 1 or invalid)")
                    #endif
                    continue
                }

                let hasIP = hasValidIPAddress(interface: interface)
                let isSystemIP = isSystemServiceIPRange(interface: interface)
                #if DEBUG
                NSLog("[VPN Detection] Found ipsec interface: \(name)")
                NSLog("[VPN Detection] ipsec analysis: index=\(interfaceNum), hasIP=\(hasIP), isSystemIP=\(isSystemIP)")
                #endif
                // Treat ipsec as VPN only when it has a valid non-system IP.
                if hasIP && !isSystemIP {
                    #if DEBUG
                    NSLog("[VPN Detection] VPN detected on \(name) (ipsec)")
                    #endif
                    return true
                } else {
                    #if DEBUG
                    if !hasIP {
                        NSLog("[VPN Detection] ipsec interface skipped (no valid IP)")
                    } else {
                        NSLog("[VPN Detection] ipsec interface skipped (system service IP range)")
                    }
                    #endif
                }
            }

            // Optional: Check for ppp interfaces (very rare on iOS, but PPTP used to use these)
            // if name.hasPrefix("ppp") && hasValidIPAddress(interface: interface) {
            //     NSLog("[VPN Detection] ✅ VPN DETECTED on \(name)")
            //     return true
            // }
        }

        #if DEBUG
        if !allInterfaces.isEmpty {
            NSLog("[VPN Debug] All tunnel interfaces found:")
            for iface in allInterfaces {
                NSLog("[VPN Debug]   - \(iface.name): hasIP=\(iface.hasIP), IP=\(iface.ipInfo)")
            }
        }
        #endif

        return false
    }

    /// Check if an interface uses a system service IP range
    /// Returns true if the IP address belongs to known Apple system services
    private func isSystemServiceIPRange(interface: UnsafeMutablePointer<ifaddrs>) -> Bool {
        guard let addr = interface.pointee.ifa_addr else {
            return false
        }
        let family = addr.pointee.sa_family

        if family == AF_INET {
            let sockaddr = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = sockaddr.sin_addr.s_addr
            let ipHost = UInt32(bigEndian: ip)
            let firstOctet = UInt8((ipHost >> 24) & 0xFF)
            let secondOctet = UInt8((ipHost >> 16) & 0xFF)

            // Filter out common system service IP ranges used by iOS:
            // - 10.0.0.0/8: Private network used by iCloud Private Relay, etc.
            // - 172.16.0.0/12: Private network used by system services
            // - 192.168.0.0/16: Private network (less common for system services)
            // - 198.18.0.0/15: Benchmarking (can be used by iOS diagnostics)
            // - 169.254.0.0/16: Link-local (APIPA, not typically VPN)

            #if DEBUG
            NSLog("[VPN Debug] IP analysis: \(firstOctet).\(secondOctet).x.x")
            #endif

            // 10.x.x.x range - often used by Apple services
            if firstOctet == 10 {
                #if DEBUG
                NSLog("[VPN Debug] Detected 10.x.x.x range - likely system service")
                #endif
                return true
            }

            // 172.16.x.x to 172.31.x.x range - Apple system services
            if firstOctet == 172 && secondOctet >= 16 && secondOctet <= 31 {
                #if DEBUG
                NSLog("[VPN Debug] Detected 172.16-31.x.x range - likely system service")
                #endif
                return true
            }

            // 169.254.x.x range - link-local, not VPN
            if firstOctet == 169 && secondOctet == 254 {
                #if DEBUG
                NSLog("[VPN Debug] Detected 169.254.x.x range - link-local, not VPN")
                #endif
                return true
            }
        }

        return false
    }

    /// Get IP address information for debugging
    private func getIPAddressInfo(interface: UnsafeMutablePointer<ifaddrs>) -> String {
        guard let addr = interface.pointee.ifa_addr else {
            return "none"
        }
        let family = addr.pointee.sa_family

        if family == AF_INET {
            let sockaddr = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = sockaddr.sin_addr.s_addr
            let ipHost = UInt32(bigEndian: ip)
            let a = UInt8((ipHost >> 24) & 0xFF)
            let b = UInt8((ipHost >> 16) & 0xFF)
            let c = UInt8((ipHost >> 8) & 0xFF)
            let d = UInt8(ipHost & 0xFF)
            return "\(a).\(b).\(c).\(d)"
        } else if family == AF_INET6 {
            return "IPv6"
        }
        return "unknown"
    }

    /// Check if an interface has a valid IP address assigned
    /// This helps distinguish between configured-but-inactive and active VPN connections
    ///
    /// Returns true if the interface has a valid IPv4 or IPv6 address
    /// Filters out loopback and link-local addresses
    private func hasValidIPAddress(interface: UnsafeMutablePointer<ifaddrs>) -> Bool {
        guard let addr = interface.pointee.ifa_addr else {
            #if DEBUG
            NSLog("[VPN Detection] No address found")
            #endif
            return false
        }
        let family = addr.pointee.sa_family

        if family == AF_INET {
            // IPv4 address check
            let sockaddr = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = sockaddr.sin_addr.s_addr

            // Convert to host byte order for easier checking
            let ipHost = UInt32(bigEndian: ip)

            // Extract octets (network byte order, so reversed)
            let firstOctet = UInt8((ipHost >> 24) & 0xFF)
            let secondOctet = UInt8((ipHost >> 16) & 0xFF)

            #if DEBUG
            NSLog("[VPN Detection] IPv4: \(firstOctet).\(secondOctet).x.x")
            #endif

            // Exclude:
            // - Zero address (0.0.0.0)
            if ip == 0 {
                #if DEBUG
                NSLog("[VPN Detection] Rejected: Zero address")
                #endif
                return false
            }

            // - Loopback (127.0.0.0/8)
            if firstOctet == 127 {
                #if DEBUG
                NSLog("[VPN Detection] Rejected: Loopback")
                #endif
                return false
            }

            // - Link-local (169.254.0.0/16)
            if firstOctet == 169 && secondOctet == 254 {
                #if DEBUG
                NSLog("[VPN Detection] Rejected: Link-local")
                #endif
                return false
            }

            #if DEBUG
            // VPN typical ranges (for debugging):
            // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            if firstOctet == 10 {
                NSLog("[VPN Detection] Accepted: Private 10.x.x.x (common VPN range)")
            } else if firstOctet == 172 && secondOctet >= 16 && secondOctet <= 31 {
                NSLog("[VPN Detection] Accepted: Private 172.16-31.x.x (common VPN range)")
            } else if firstOctet == 192 && secondOctet == 168 {
                NSLog("[VPN Detection] Accepted: Private 192.168.x.x")
            } else {
                NSLog("[VPN Detection] Accepted: Public IP")
            }
            #endif

            return true

        } else if family == AF_INET6 {
            // IPv6 address check
            let sockaddr = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            let addr6 = sockaddr.sin6_addr

            // Check if it's not loopback (::1) or link-local (fe80::/10)
            let bytes = withUnsafeBytes(of: addr6.__u6_addr.__u6_addr8) { Array($0) }

            // Loopback: all zeros except last byte is 1
            let isLoopback = bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] == 1

            // Link-local: starts with fe80
            let isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80

            #if DEBUG
            NSLog("[VPN Detection] IPv6: \(String(format: "%02x%02x", bytes[0], bytes[1])):...")
            #endif

            if isLoopback {
                #if DEBUG
                NSLog("[VPN Detection] Rejected: Loopback ::1")
                #endif
                return false
            }
            if isLinkLocal {
                #if DEBUG
                NSLog("[VPN Detection] Rejected: Link-local fe80::")
                #endif
                return false
            }

            #if DEBUG
            NSLog("[VPN Detection] Accepted: Valid IPv6")
            #endif
            return true
        }

        #if DEBUG
        NSLog("[VPN Detection] Unknown address family: \(family)")
        #endif
        return false
    }

    /// Looks for tunnel interfaces that have their own scoped network settings.
    private func checkVpnScopedInterfaces(ignoring ignored: Set<String>) -> Bool {
        guard let proxySettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
              let scopes = proxySettings["__SCOPED__"] as? [String: Any] else {
            return false
        }

        let tunnelPrefixes = ["utun", "tun", "tap", "ppp", "ipsec"]
        return scopes.keys.contains { name in
            !ignored.contains(name) && tunnelPrefixes.contains { name.lowercased().hasPrefix($0) }
        }
    }
}