package com.app.security

import android.content.Context
import android.util.Log

/**
 * Kotlin wrapper for native C security checks
 * 
 * Native code is significantly harder to reverse engineer than Java/Kotlin.
 * Use this for the most sensitive security checks.
 */
object NativeSecurity {

    private const val TAG = "NativeSecurity"
    private var isLoaded = false

    init {
        try {
            System.loadLibrary("native_security")
            isLoaded = true
            Log.i(TAG, "Native security library loaded")
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "Failed to load native security library", e)
            isLoaded = false
        }
    }

    /**
     * Check if native library is available
     */
    fun isAvailable(): Boolean = isLoaded

    /**
     * Check if debugger is attached (native implementation)
     */
    external fun isDebuggerAttached(): Boolean

    /**
     * Check if device is rooted (native implementation)
     */
    external fun isRooted(): Boolean

    /**
     * Check if running on emulator (native implementation)
     */
    external fun isEmulator(): Boolean

    /**
     * Check if hooking framework is present (native implementation)
     */
    external fun isHooked(): Boolean

    /**
     * Decrypt an encrypted string using XOR
     * 
     * @param encrypted Encrypted bytes
     * @param key Decryption key bytes
     * @return Decrypted string
     */
    external fun decryptString(encrypted: ByteArray, key: ByteArray): String

    /**
     * Run comprehensive security check
     * 
     * @return Map of check names to boolean results
     */
    external fun runSecurityCheck(): Map<String, Boolean>

    /**
     * Safe wrapper for native checks with fallback
     */
    fun safeIsDebuggerAttached(): Boolean {
        return if (isLoaded) {
            try {
                isDebuggerAttached()
            } catch (e: Exception) {
                Log.e(TAG, "Native debug check failed", e)
                false
            }
        } else {
            false
        }
    }

    fun safeIsRooted(): Boolean {
        return if (isLoaded) {
            try {
                isRooted()
            } catch (e: Exception) {
                Log.e(TAG, "Native root check failed", e)
                false
            }
        } else {
            false
        }
    }

    fun safeIsEmulator(): Boolean {
        return if (isLoaded) {
            try {
                isEmulator()
            } catch (e: Exception) {
                Log.e(TAG, "Native emulator check failed", e)
                false
            }
        } else {
            false
        }
    }

    fun safeIsHooked(): Boolean {
        return if (isLoaded) {
            try {
                isHooked()
            } catch (e: Exception) {
                Log.e(TAG, "Native hooking check failed", e)
                false
            }
        } else {
            false
        }
    }

    fun safeRunSecurityCheck(): Map<String, Boolean> {
        return if (isLoaded) {
            try {
                runSecurityCheck()
            } catch (e: Exception) {
                Log.e(TAG, "Native security check failed", e)
                emptyMap()
            }
        } else {
            emptyMap()
        }
    }

    /**
     * Combined security check using both native and Kotlin implementations
     * Returns true if any check fails
     */
    fun runCombinedSecurityCheck(context: Context): SecurityCheckResult {
        val kotlinPlugin = IntegrityPlugin()
        
        val nativeResults = safeRunSecurityCheck()
        
        // Combine native and Kotlin results
        val isDebugger = safeIsDebuggerAttached() || 
                        AntiDebugPlugin(context).isDebuggerAttached()
        
        val isRoot = safeIsRooted()
        
        val isEmulator = safeIsEmulator()
        
        val isHooked = safeIsHooked()
        
        return SecurityCheckResult(
            isSecure = !isDebugger && !isRoot && !isEmulator && !isHooked,
            debuggerDetected = isDebugger,
            rootDetected = isRoot,
            emulatorDetected = isEmulator,
            hookingDetected = isHooked,
            nativeAvailable = isLoaded,
            rawNativeResults = nativeResults
        )
    }
}

/**
 * Result of combined security check
 */
data class SecurityCheckResult(
    val isSecure: Boolean,
    val debuggerDetected: Boolean,
    val rootDetected: Boolean,
    val emulatorDetected: Boolean,
    val hookingDetected: Boolean,
    val nativeAvailable: Boolean,
    val rawNativeResults: Map<String, Boolean>
) {
    fun getThreats(): List<String> {
        val threats = mutableListOf<String>()
        if (debuggerDetected) threats.add("DEBUGGER")
        if (rootDetected) threats.add("ROOT")
        if (emulatorDetected) threats.add("EMULATOR")
        if (hookingDetected) threats.add("HOOKING")
        return threats
    }
}
