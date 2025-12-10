import Foundation
import Flutter

/// Anti-debugging protection for iOS
///
/// Detects:
/// - Debugger attachment (ptrace)
/// - LLDB/GDB presence
/// - Sysctl-based detection
/// - Exception port monitoring
/// - Timing anomalies
public class AntiDebugPlugin: NSObject {
    
    private static let channelName = "com.app.security/antidebug"
    
    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(
            name: channelName,
            binaryMessenger: registrar.messenger()
        )
        let instance = AntiDebugPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
    }
}

extension AntiDebugPlugin: FlutterPlugin {
    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "isDebuggerAttached":
            result(isDebuggerAttached())
        case "isDebugBuild":
            result(isDebugBuild())
        case "isBeingTraced":
            result(isBeingTraced())
        case "runFullCheck":
            result(runFullAntiDebugCheck())
        default:
            result(FlutterMethodNotImplemented)
        }
    }
}

// MARK: - Debug Detection Methods

extension AntiDebugPlugin {
    
    /// Check if debugger is attached
    func isDebuggerAttached() -> Bool {
        return checkSysctl() ||
               isBeingTraced() ||
               checkExceptionPorts() ||
               checkDyldEnv()
    }
    
    /// Check if debug build
    func isDebugBuild() -> Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
    
    /// Check ptrace-based tracing
    func isBeingTraced() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        
        if result != 0 {
            return false
        }
        
        // Check P_TRACED flag
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }
    
    /// Sysctl-based debugger detection
    private func checkSysctl() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        
        guard result == 0 else { return false }
        
        // P_TRACED indicates debugger
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }
    
    /// Check for exception port hijacking (LLDB uses this)
    private func checkExceptionPorts() -> Bool {
        var count: mach_msg_type_number_t = 0
        var masks: [exception_mask_t] = Array(repeating: 0, count: Int(EXC_TYPES_COUNT))
        var ports: [mach_port_t] = Array(repeating: 0, count: Int(EXC_TYPES_COUNT))
        var behaviors: [exception_behavior_t] = Array(repeating: 0, count: Int(EXC_TYPES_COUNT))
        var flavors: [thread_state_flavor_t] = Array(repeating: 0, count: Int(EXC_TYPES_COUNT))
        
        let result = withUnsafeMutablePointer(to: &count) { countPtr in
            masks.withUnsafeMutableBufferPointer { masksPtr in
                ports.withUnsafeMutableBufferPointer { portsPtr in
                    behaviors.withUnsafeMutableBufferPointer { behaviorsPtr in
                        flavors.withUnsafeMutableBufferPointer { flavorsPtr in
                            task_get_exception_ports(
                                mach_task_self_,
                                exception_mask_t(EXC_MASK_ALL),
                                masksPtr.baseAddress!,
                                countPtr,
                                portsPtr.baseAddress!,
                                behaviorsPtr.baseAddress!,
                                flavorsPtr.baseAddress!
                            )
                        }
                    }
                }
            }
        }
        
        guard result == KERN_SUCCESS else { return false }
        
        // Check if any exception port is set (indicates debugger)
        for i in 0..<Int(count) {
            if ports[i] != 0 && ports[i] != mach_task_self_ {
                return true
            }
        }
        
        return false
    }
    
    /// Check DYLD environment variables (used by debuggers)
    private func checkDyldEnv() -> Bool {
        let suspiciousEnvVars = [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
            "_MSSafeMode"
        ]
        
        for envVar in suspiciousEnvVars {
            if getenv(envVar) != nil {
                return true
            }
        }
        
        return false
    }
    
    /// Timing-based debug detection
    private func checkTimingAnomaly() -> Bool {
        let iterations = 10000
        let maxExpectedMs: Double = 5.0
        
        let start = CFAbsoluteTimeGetCurrent()
        
        var sum: Int64 = 0
        for i in 0..<iterations {
            sum += Int64(i * i)
        }
        
        let elapsed = (CFAbsoluteTimeGetCurrent() - start) * 1000
        
        // If took way longer than expected, might be debugged
        return elapsed > maxExpectedMs * 10
    }
    
    /// Run comprehensive anti-debug check
    func runFullAntiDebugCheck() -> [String: Any] {
        var results: [String: Any] = [:]
        
        results["sysctl_traced"] = checkSysctl()
        results["ptrace_traced"] = isBeingTraced()
        results["exception_ports"] = checkExceptionPorts()
        results["dyld_env"] = checkDyldEnv()
        results["debug_build"] = isDebugBuild()
        results["timing_anomaly"] = checkTimingAnomaly()
        
        let isDebugged = results.values.contains { ($0 as? Bool) == true }
        results["is_debugged"] = isDebugged
        
        return results
    }
    
    /// Deny ptrace attachment (call early in app lifecycle)
    /// Note: This uses private API and may cause App Store rejection
    @discardableResult
    func denyPtrace() -> Bool {
        // PT_DENY_ATTACH = 31
        let PT_DENY_ATTACH: Int32 = 31
        
        // This prevents debuggers from attaching
        // WARNING: May cause App Store rejection
        let result = ptrace(PT_DENY_ATTACH, 0, nil, 0)
        return result == 0
    }
    
    /// Exit app if debugger detected (use with caution)
    func exitIfDebugged() {
        if isDebuggerAttached() {
            exit(1)
        }
    }
    
    /// Start continuous anti-debug monitoring
    func startAntiDebugMonitor(intervalSeconds: Double = 5.0, onDetected: @escaping () -> Void) {
        DispatchQueue.global(qos: .background).async { [weak self] in
            while true {
                Thread.sleep(forTimeInterval: intervalSeconds)
                
                if self?.isDebuggerAttached() == true {
                    DispatchQueue.main.async {
                        onDetected()
                    }
                }
            }
        }
    }
}

// MARK: - Ptrace Import

// Import ptrace from system
@_silgen_name("ptrace")
private func ptrace(_ request: Int32, _ pid: pid_t, _ addr: UnsafeMutableRawPointer?, _ data: Int32) -> Int32
