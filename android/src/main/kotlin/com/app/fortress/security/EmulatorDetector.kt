package com.app.fortress.security

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

/**
 * PRODUCTION-GRADE EMULATOR DETECTOR
 *
 * Implements a heuristic scoring system to detect emulators.
 * Based on RootBeer methodology + proprietary EGL/Hardware checks.
 */
class EmulatorDetector(
    private val context: Context,
    private val nativeCheck: () -> Boolean
) {

    companion object {
        private const val TAG = "AppFortress"
        private const val MIN_SCORE_THRESHOLD = 3
    }

    fun isEmulator(): Boolean {
        var score = 0

        Log.d(TAG, "=== EMULATOR DETECTION START ===")
        
        // === CRITICAL: Hardware EGL Emulation Check (5 points) ===
        // Detects sophisticated spoofing (BlueStacks, etc.)
        if (checkHardwareEglEmulation()) {
            score += 5
            Log.d(TAG, "✓ Hardware EGL emulation detected (+5 points)")
        }
        
        // === CRITICAL: Unknown Manufacturer (5 points) ===
        if (checkUnknownManufacturer()) {
            score += 5
            Log.d(TAG, "✓ Unknown manufacturer detected (+5 points)")
        }
        
        // === CRITICAL: CPU ABI CHECK (6 points) ===
        val abiScore = checkCpuAbi()
        score += abiScore
        if (abiScore > 0) {
            Log.d(TAG, "✓ CPU ABI: x86/x86_64 detected (+$abiScore points)")
        }

        // === HIGH: System Properties (4 points each) ===
        if (checkQemuKernelProperty()) {
            score += 4
            Log.d(TAG, "✓ QEMU kernel property detected (+4 points)")
        }
        
        if (checkEmulatorBuildProperties()) {
            score += 4
            Log.d(TAG, "✓ Emulator build properties detected (+4 points)")
        }

        // === MEDIUM: Hardware & Product Checks (3 points each) ===
        if (checkGoldfishHardware()) {
            score += 3
            Log.d(TAG, "✓ Goldfish/Ranchu hardware detected (+3 points)")
        }
        
        if (checkGenericProduct()) {
            score += 3
            Log.d(TAG, "✓ Generic/SDK product detected (+3 points)")
        }

        // === File System Checks (3 points) ===
        if (checkEmulatorFiles()) {
            score += 3
            Log.d(TAG, "✓ Emulator files detected (+3 points)")
        }

        // === LOW: Additional Indicators (2 points each) ===
        if (checkEmulatorPackages()) {
            score += 2
            Log.d(TAG, "✓ Emulator packages detected (+2 points)")
        }
        
        if (checkOperatorNameAndroid()) {
            score += 2
            Log.d(TAG, "✓ Android operator name detected (+2 points)")
        }

        // === Native Checks (4 points) ===
        if (nativeCheck()) {
            score += 4
            Log.d(TAG, "✓ Native emulator check positive (+4 points)")
        }

        val isEmulator = score >= MIN_SCORE_THRESHOLD
        
        Log.d(TAG, "=== EMULATOR DETECTION RESULT ===")
        Log.d(TAG, "Total Score: $score / Threshold: $MIN_SCORE_THRESHOLD")
        Log.d(TAG, "Is Emulator: $isEmulator")
        Log.d(TAG, "================================")
        
        return isEmulator
    }

    private fun getSystemProperty(name: String): String? {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", name))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val value = reader.readLine()?.trim()
            reader.close()
            process.waitFor()
            if (value.isNullOrEmpty()) null else value
        } catch (e: Exception) {
            null
        }
    }

    private fun checkHardwareEglEmulation(): Boolean {
        return try {
            val egl = getSystemProperty("ro.hardware.egl")
            val result = egl?.lowercase() == "emulation"
            if (result) {
                Log.d(TAG, "Hardware EGL: $egl (EMULATOR DETECTED)")
            } else {
                Log.d(TAG, "Hardware EGL: $egl (real device)")
            }
            result
        } catch (e: Exception) {
            false
        }
    }

    private fun checkUnknownManufacturer(): Boolean {
        val manufacturers = listOf(
            Build.MANUFACTURER,
            getSystemProperty("ro.product.manufacturer"),
            getSystemProperty("ro.product.product.manufacturer"),
            getSystemProperty("ro.product.vendor.manufacturer")
        )
        return manufacturers.any { it?.lowercase() == "unknown" }
    }

    private fun checkCpuAbi(): Int {
        var score = 0
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            val abis = Build.SUPPORTED_ABIS
            val x86Abis = arrayOf("x86", "x86_64")
            
            val hasX86 = abis.any { abi -> x86Abis.any { x86 -> abi.contains(x86) } }
            // Some sophisticated emulators (BlueStacks) spoof ARM, 
            // so absence of ARM is cleaner check for generic emulators
            val hasArm = abis.any { abi -> abi.contains("arm") }

            if (hasX86) {
                score += if (!hasArm) 6 else 3
            }
        }
        return score
    }

    private fun checkQemuKernelProperty(): Boolean {
        return try {
            val qemuProp = getSystemProperty("ro.kernel.qemu")
            val qemuAndroidProp = getSystemProperty("ro.kernel.android.qemu")
            qemuProp == "1" || qemuAndroidProp == "1"
        } catch (e: Exception) {
            false
        }
    }

    private fun checkEmulatorBuildProperties(): Boolean {
        val emulatorKeywords = listOf(
            "goldfish", "ranchu", "qemu", "vbox", "genymotion",
            "rox", "nox", "memu", "ldplayer", "bluestacks", "bignox"
        )
        
        val properties = listOf(
            Build.HARDWARE, Build.FINGERPRINT, Build.MODEL, 
            Build.MANUFACTURER, Build.BRAND, Build.DEVICE, Build.PRODUCT
        )

        return properties.any { prop ->
            val lowerProp = prop.lowercase()
            emulatorKeywords.any { keyword -> lowerProp.contains(keyword) }
        }
    }

    private fun checkGoldfishHardware(): Boolean {
        val hardware = Build.HARDWARE.lowercase()
        return hardware.contains("goldfish") || 
               hardware.contains("ranchu") || 
               hardware.contains("vbox86")
    }

    private fun checkGenericProduct(): Boolean {
        val product = Build.PRODUCT.lowercase()
        return product == "sdk" || 
               product == "google_sdk" || 
               product.contains("sdk_gphone") ||
               product == "sdk_x86" ||
               product == "vbox86p" ||
               product == "emulator"
    }

    private fun checkEmulatorFiles(): Boolean {
        val files = listOf(
            "/dev/socket/qemud", "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so", "/sys/qemu_trace",
            "/system/bin/qemu-props", "/dev/socket/genyd",
            "/dev/socket/baseband_genyd", "/system/bin/genymotion-vbox-sf",
            "/mnt/windows/BstSharedFolder", "/data/data/com.bluestacks.appmart",
            "/system/bin/nox-prop", "/data/property/persist.nox.modem.path",
            "/system/bin/memu-prop", "/system/bin/ld-prop"
        )
        return files.any { File(it).exists() }
    }

    private fun checkEmulatorPackages(): Boolean {
        val packages = listOf(
            "com.google.android.launcher.layouts.genymotion",
            "com.bluestacks", "com.bignox.app", "com.vphone.launcher"
        )
        val pm = context.packageManager
        return packages.any { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (e: Exception) { false }
        }
    }

    private fun checkOperatorNameAndroid(): Boolean {
         val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? android.telephony.TelephonyManager
         return tm?.networkOperatorName?.lowercase() == "android"
    }
}
