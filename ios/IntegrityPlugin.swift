import Flutter
import UIKit
import DeviceCheck
import CryptoKit
import Security
import MachO

/// Production-grade security plugin for Flutter
///
/// Provides:
/// - App Attest API attestation
/// - Jailbreak detection
/// - Simulator detection
/// - Hooking framework detection
/// - Code signature verification
public class IntegrityPlugin: NSObject, FlutterPlugin {
    
    private static let channelName = "com.app.security/integrity"
    
    // App Attest key identifier storage
    private var attestKeyId: String?
    private let keyIdKey = "com.app.security.attestKeyId"
    
    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(
            name: channelName,
            binaryMessenger: registrar.messenger()
        )
        let instance = IntegrityPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
    }
    
    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "requestAttestation":
            guard let args = call.arguments as? [String: Any],
                  let nonce = args["nonce"] as? String else {
                result(FlutterError(
                    code: "INVALID_ARGUMENT",
                    message: "Nonce is required",
                    details: nil
                ))
                return
            }
            requestAttestation(nonce: nonce, result: result)
            
        case "getDeviceInfo":
            getDeviceInfo(result: result)
            
        case "checkRoot":
            result(checkJailbreak())
            
        case "checkEmulator":
            result(checkSimulator())
            
        case "checkHooking":
            result(checkHooking())
            
        case "verifySignature":
            guard let args = call.arguments as? [String: Any],
                  let expected = args["expected_signatures"] as? [String] else {
                result(true) // No signatures to verify
                return
            }
            result(verifyCodeSignature(expected: expected))
            
        default:
            result(FlutterMethodNotImplemented)
        }
    }
    
    // MARK: - App Attest API
    
    private func requestAttestation(nonce: String, result: @escaping FlutterResult) {
        guard #available(iOS 14.0, *) else {
            result(FlutterError(
                code: "SERVICE_UNAVAILABLE",
                message: "App Attest requires iOS 14.0 or later",
                details: nil
            ))
            return
        }
        
        let service = DCAppAttestService.shared
        
        guard service.isSupported else {
            result(FlutterError(
                code: "SERVICE_UNAVAILABLE",
                message: "App Attest is not supported on this device",
                details: nil
            ))
            return
        }
        
        // Check for existing key or generate new one
        if let existingKeyId = loadKeyId() {
            // Use existing key for assertion
            generateAssertion(keyId: existingKeyId, nonce: nonce, result: result)
        } else {
            // Generate new key and attestation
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
                    result(FlutterError(
                        code: "KEY_GENERATION_FAILED",
                        message: error.localizedDescription,
                        details: nil
                    ))
                }
                return
            }
            
            guard let keyId = keyId else {
                DispatchQueue.main.async {
                    result(FlutterError(
                        code: "KEY_GENERATION_FAILED",
                        message: "Failed to generate key ID",
                        details: nil
                    ))
                }
                return
            }
            
            // Create client data hash
            guard let clientDataHash = self.createClientDataHash(nonce: nonce) else {
                DispatchQueue.main.async {
                    result(FlutterError(
                        code: "HASH_FAILED",
                        message: "Failed to create client data hash",
                        details: nil
                    ))
                }
                return
            }
            
            // Request attestation
            service.attestKey(keyId, clientDataHash: clientDataHash) { [weak self] attestation, error in
                guard let self = self else { return }
                
                DispatchQueue.main.async {
                    if let error = error {
                        result(FlutterError(
                            code: "ATTESTATION_FAILED",
                            message: error.localizedDescription,
                            details: nil
                        ))
                        return
                    }
                    
                    guard let attestation = attestation else {
                        result(FlutterError(
                            code: "ATTESTATION_FAILED",
                            message: "No attestation returned",
                            details: nil
                        ))
                        return
                    }
                    
                    // Save key ID for future assertions
                    self.saveKeyId(keyId)
                    
                    let resultMap: [String: Any?] = [
                        "token": attestation.base64EncodedString(),
                        "platform": "ios",
                        "keyId": keyId,
                        "timestamp": Int(Date().timeIntervalSince1970 * 1000),
                        "metadata": [
                            "bundle_id": Bundle.main.bundleIdentifier ?? "",
                            "is_attestation": true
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
            result(FlutterError(
                code: "HASH_FAILED",
                message: "Failed to create client data hash",
                details: nil
            ))
            return
        }
        
        service.generateAssertion(keyId, clientDataHash: clientDataHash) { [weak self] assertion, error in
            DispatchQueue.main.async {
                if let error = error {
                    // Key might be invalid, try regenerating
                    self?.clearKeyId()
                    self?.generateKeyAndAttest(nonce: nonce, result: result)
                    return
                }
                
                guard let assertion = assertion else {
                    result(FlutterError(
                        code: "ASSERTION_FAILED",
                        message: "No assertion returned",
                        details: nil
                    ))
                    return
                }
                
                let resultMap: [String: Any?] = [
                    "token": assertion.base64EncodedString(),
                    "platform": "ios",
                    "keyId": keyId,
                    "timestamp": Int(Date().timeIntervalSince1970 * 1000),
                    "metadata": [
                        "bundle_id": Bundle.main.bundleIdentifier ?? "",
                        "is_attestation": false
                    ]
                ]
                
                result(resultMap)
            }
        }
    }
    
    private func createClientDataHash(nonce: String) -> Data? {
        guard let nonceData = nonce.data(using: .utf8) else { return nil }
        
        if #available(iOS 13.0, *) {
            let hash = SHA256.hash(data: nonceData)
            return Data(hash)
        } else {
            var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
            nonceData.withUnsafeBytes {
                _ = CC_SHA256($0.baseAddress, CC_LONG(nonceData.count), &hash)
            }
            return Data(hash)
        }
    }
    
    // MARK: - Key Storage
    
    private func saveKeyId(_ keyId: String) {
        UserDefaults.standard.set(keyId, forKey: keyIdKey)
        attestKeyId = keyId
    }
    
    private func loadKeyId() -> String? {
        if let cached = attestKeyId {
            return cached
        }
        let saved = UserDefaults.standard.string(forKey: keyIdKey)
        attestKeyId = saved
        return saved
    }
    
    private func clearKeyId() {
        UserDefaults.standard.removeObject(forKey: keyIdKey)
        attestKeyId = nil
    }
    
    // MARK: - Device Info
    
    private func getDeviceInfo(result: @escaping FlutterResult) {
        let isJailbroken = checkJailbreak()
        let isSimulator = checkSimulator()
        let hookingDetected = checkHooking()
        
        var jailbreakIndicators: [String] = []
        if checkJailbreakFiles() { jailbreakIndicators.append("suspicious_files") }
        if checkJailbreakApps() { jailbreakIndicators.append("jailbreak_apps") }
        if checkWritablePaths() { jailbreakIndicators.append("writable_paths") }
        if checkSymbolicLinks() { jailbreakIndicators.append("symbolic_links") }
        if checkDynamicLibraries() { jailbreakIndicators.append("suspicious_libraries") }
        
        let deviceInfo: [String: Any?] = [
            "platform": "ios",
            "model": getDeviceModel(),
            "manufacturer": "Apple",
            "os_version": UIDevice.current.systemVersion,
            "app_version": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
            "app_version_code": (Bundle.main.infoDictionary?["CFBundleVersion"] as? String)
                .flatMap { Int($0) },
            "package_name": Bundle.main.bundleIdentifier,
            "is_rooted": isJailbroken,
            "is_emulator": isSimulator,
            "hooking_detected": hookingDetected,
            "is_debuggable": isDebugBuild(),
            "install_source": getInstallSource(),
            "timestamp": Int(Date().timeIntervalSince1970 * 1000),
            "platform_info": [
                "system_version": UIDevice.current.systemVersion,
                "machine_id": getDeviceModel(),
                "secure_enclave_available": isSecureEnclaveAvailable(),
                "jailbreak_indicators": jailbreakIndicators,
                "code_signature_valid": verifyCodeSignature(expected: [])
            ]
        ]
        
        result(deviceInfo)
    }
    
    private func getDeviceModel() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let machineMirror = Mirror(reflecting: systemInfo.machine)
        let identifier = machineMirror.children.reduce("") { identifier, element in
            guard let value = element.value as? Int8, value != 0 else { return identifier }
            return identifier + String(UnicodeScalar(UInt8(value)))
        }
        return identifier
    }
    
    private func isSecureEnclaveAvailable() -> Bool {
        if #available(iOS 13.0, *) {
            return SecureEnclave.isAvailable
        }
        // Fallback check for older iOS
        let deviceModel = getDeviceModel()
        let secureEnclaveDevices = ["iPhone", "iPad"]
        return secureEnclaveDevices.contains { deviceModel.hasPrefix($0) }
    }
    
    private func isDebugBuild() -> Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
    
    private func getInstallSource() -> String {
        if Bundle.main.appStoreReceiptURL?.lastPathComponent == "sandboxReceipt" {
            return "testflight"
        }
        
        if let _ = Bundle.main.appStoreReceiptURL {
            return "app_store"
        }
        
        return "sideloaded"
    }
    
    // MARK: - Jailbreak Detection
    
    private func checkJailbreak() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return checkJailbreakFiles() ||
               checkJailbreakApps() ||
               checkWritablePaths() ||
               checkSymbolicLinks() ||
               checkDynamicLibraries() ||
               checkEnvironmentVariables() ||
               checkFork()
        #endif
    }
    
    private func checkJailbreakFiles() -> Bool {
        let paths = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Applications/blackra1n.app",
            "/Applications/FakeCarrier.app",
            "/Applications/Icy.app",
            "/Applications/IntelliScreen.app",
            "/Applications/MxTube.app",
            "/Applications/RockApp.app",
            "/Applications/SBSettings.app",
            "/Applications/WinterBoard.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/Library/MobileSubstrate/DynamicLibraries",
            "/bin/bash",
            "/bin/sh",
            "/etc/apt",
            "/etc/ssh/sshd_config",
            "/private/var/lib/apt",
            "/private/var/lib/cydia",
            "/private/var/stash",
            "/private/var/tmp/cydia.log",
            "/usr/bin/sshd",
            "/usr/libexec/sftp-server",
            "/usr/libexec/ssh-keysign",
            "/usr/sbin/sshd",
            "/var/cache/apt",
            "/var/lib/apt",
            "/var/lib/cydia",
            "/var/log/syslog",
            "/var/mobile/Library/SBSettings/Themes",
            "/System/Library/LaunchDaemons/com.ikey.bbot.plist",
            "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist"
        ]
        
        for path in paths {
            if FileManager.default.fileExists(atPath: path) {
                return true
            }
        }
        
        return false
    }
    
    private func checkJailbreakApps() -> Bool {
        let apps = [
            "cydia://",
            "sileo://",
            "zbra://",
            "filza://",
            "activator://"
        ]
        
        for app in apps {
            if let url = URL(string: app), UIApplication.shared.canOpenURL(url) {
                return true
            }
        }
        
        return false
    }
    
    private func checkWritablePaths() -> Bool {
        let paths = [
            "/",
            "/root/",
            "/private/",
            "/jb/"
        ]
        
        for path in paths {
            let testPath = path + ".jailbreak_test_\(UUID().uuidString)"
            do {
                try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
                try FileManager.default.removeItem(atPath: testPath)
                return true
            } catch {
                continue
            }
        }
        
        return false
    }
    
    private func checkSymbolicLinks() -> Bool {
        let paths = [
            "/var/lib/undecimus/apt",
            "/Applications",
            "/Library/Ringtones",
            "/Library/Wallpaper",
            "/usr/arm-apple-darwin9",
            "/usr/include",
            "/usr/libexec",
            "/usr/share"
        ]
        
        for path in paths {
            var s = stat()
            if lstat(path, &s) == 0 {
                if (s.st_mode & S_IFLNK) == S_IFLNK {
                    return true
                }
            }
        }
        
        return false
    }
    
    private func checkDynamicLibraries() -> Bool {
        let suspiciousLibs = [
            "SubstrateLoader",
            "SubstrateInserter",
            "SubstrateBootstrap",
            "MobileSubstrate",
            "TweakInject",
            "CydiaSubstrate",
            "cynject",
            "CustomWidgetIcons",
            "PreferenceLoader",
            "RocketBootstrap",
            "WeeLoader",
            "/.LZEnvironmentVariables",
            "libsparkcolourpicker",
            "AppSyncUnified",
            "Liberty.dylib",
            "ABypass.dylib",
            "FlyJB.dylib",
            "Substitute",
            "Cephei",
            "libhooker",
            "TweakLoader",
            "Injector"
        ]
        
        for i in 0..<_dyld_image_count() {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName)
            
            for lib in suspiciousLibs {
                if name.lowercased().contains(lib.lowercased()) {
                    return true
                }
            }
        }
        
        return false
    }
    
    private func checkEnvironmentVariables() -> Bool {
        let env = ProcessInfo.processInfo.environment
        
        if env["DYLD_INSERT_LIBRARIES"] != nil {
            return true
        }
        
        if let libraries = env["DYLD_LIBRARY_PATH"], !libraries.isEmpty {
            return true
        }
        
        return false
    }
    
    private func checkFork() -> Bool {
        let pid = fork()
        if pid >= 0 {
            if pid > 0 {
                kill(pid, SIGTERM)
            }
            return true
        }
        return false
    }
    
    // MARK: - Simulator Detection
    
    private func checkSimulator() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }
    
    // MARK: - Hooking Detection
    
    private func checkHooking() -> Bool {
        return checkFrida() ||
               checkObjCSwizzling() ||
               checkSuspiciousLibraries()
    }
    
    private func checkFrida() -> Bool {
        // Check for Frida server port
        let fridaPort: UInt16 = 27042
        
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = fridaPort.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        
        close(sock)
        return result == 0
    }
    
    private func checkObjCSwizzling() -> Bool {
        // Check for common swizzled methods
        let selectors = [
            #selector(UIApplication.canOpenURL(_:)),
            #selector(FileManager.fileExists(atPath:))
        ]
        
        for selector in selectors {
            let method = class_getInstanceMethod(NSObject.self, selector)
            if method != nil {
                let imp = method_getImplementation(method!)
                var info = Dl_info()
                if dladdr(unsafeBitCast(imp, to: UnsafeRawPointer.self), &info) != 0 {
                    let imageName = String(cString: info.dli_fname)
                    if !imageName.contains("/System/") && !imageName.contains("/usr/lib/") {
                        return true
                    }
                }
            }
        }
        
        return false
    }
    
    private func checkSuspiciousLibraries() -> Bool {
        let suspicious = ["frida", "cycript", "ssl_kill", "shadow"]
        
        for i in 0..<_dyld_image_count() {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName).lowercased()
            
            for lib in suspicious {
                if name.contains(lib) {
                    return true
                }
            }
        }
        
        return false
    }
    
    // MARK: - Code Signature Verification
    
    private func verifyCodeSignature(expected: [String]) -> Bool {
        guard let executableURL = Bundle.main.executableURL else {
            return false
        }
        
        var staticCode: SecStaticCode?
        let status = SecStaticCodeCreateWithPath(
            executableURL as CFURL,
            SecCSFlags(rawValue: 0),
            &staticCode
        )
        
        guard status == errSecSuccess, let code = staticCode else {
            return false
        }
        
        let requirement: SecRequirement? = nil
        let validationStatus = SecStaticCodeCheckValidity(
            code,
            SecCSFlags(rawValue: kSecCSCheckAllArchitectures),
            requirement
        )
        
        return validationStatus == errSecSuccess
    }
}

// MARK: - CommonCrypto Import

import CommonCrypto
