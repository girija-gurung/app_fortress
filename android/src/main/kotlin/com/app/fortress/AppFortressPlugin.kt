package com.app.fortress

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.os.Process
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import kotlinx.coroutines.*
import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest

/**
 * AppFortressPlugin - Production-grade security plugin for Flutter
 *
 * Features:
 * - Play Integrity API attestation
 * - Root detection (multi-layer)
 * - Emulator detection
 * - Hooking framework detection (Frida, Xposed, Substrate)
 * - Debugger detection
 * - Signature verification
 * - Native security checks via JNI
 */
class AppFortressPlugin : FlutterPlugin, MethodCallHandler {

    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())

    companion object {
        private const val CHANNEL_NAME = "com.app.fortress/security"
        
        // Configure these in your app
        var cloudProjectNumber: Long = 0L
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, CHANNEL_NAME)
        channel.setMethodCallHandler(this)
        context = binding.applicationContext
        
        // Load native library
        try {
            System.loadLibrary("app_fortress_native")
        } catch (e: UnsatisfiedLinkError) {
            // Native library not available, continue with Kotlin-only checks
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        scope.cancel()
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        when (call.method) {
            "configure" -> {
                cloudProjectNumber = (call.argument<Number>("cloudProjectNumber"))?.toLong() ?: 0L
                result.success(true)
            }
            "requestAttestation" -> {
                val nonce = call.argument<String>("nonce")
                if (nonce.isNullOrEmpty()) {
                    result.error("INVALID_ARGUMENT", "Nonce is required", null)
                    return
                }
                requestAttestation(nonce, result)
            }
            "getDeviceSecurityInfo" -> getDeviceSecurityInfo(result)
            "isRooted" -> result.success(isRooted())
            "isEmulator" -> result.success(isEmulator())
            "isDebuggerAttached" -> result.success(isDebuggerAttached())
            "isHookingDetected" -> result.success(isHookingDetected())
            "verifySignature" -> {
                @Suppress("UNCHECKED_CAST")
                val expected = call.argument<List<String>>("expectedSignatures") ?: emptyList()
                result.success(verifySignature(expected))
            }
            "runFullSecurityCheck" -> runFullSecurityCheck(result)
            "getPlatformVersion" -> result.success("Android ${Build.VERSION.RELEASE}")
            else -> result.notImplemented()
        }
    }

    // ==================== PLAY INTEGRITY API ====================

    private fun requestAttestation(nonce: String, result: Result) {
        if (cloudProjectNumber == 0L) {
            result.error("CONFIGURATION_ERROR", "Cloud project number not configured. Call configure() first.", null)
            return
        }

        scope.launch {
            try {
                val integrityManager = IntegrityManagerFactory.create(context)

                val request = IntegrityTokenRequest.builder()
                    .setCloudProjectNumber(cloudProjectNumber)
                    .setNonce(nonce)
                    .build()

                val tokenResponse = withContext(Dispatchers.IO) {
                    integrityManager.requestIntegrityToken(request)
                }

                tokenResponse.addOnSuccessListener { response ->
                    val resultMap = hashMapOf<String, Any?>(
                        "token" to response.token(),
                        "platform" to "android",
                        "timestamp" to System.currentTimeMillis(),
                        "metadata" to hashMapOf(
                            "packageName" to context.packageName,
                            "sdkVersion" to Build.VERSION.SDK_INT
                        )
                    )
                    result.success(resultMap)
                }

                tokenResponse.addOnFailureListener { e ->
                    val errorCode = when {
                        e.message?.contains("API_NOT_AVAILABLE") == true -> "SERVICE_UNAVAILABLE"
                        e.message?.contains("NETWORK") == true -> "NETWORK_ERROR"
                        e.message?.contains("TOO_MANY_REQUESTS") == true -> "RATE_LIMITED"
                        else -> "ATTESTATION_FAILED"
                    }
                    result.error(errorCode, e.message, null)
                }
            } catch (e: Exception) {
                result.error("ATTESTATION_FAILED", e.message, null)
            }
        }
    }

    // ==================== DEVICE INFO ====================

    @SuppressLint("HardwareIds")
    private fun getDeviceSecurityInfo(result: Result) {
        try {
            val packageInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNATURES
            )

            val threats = mutableListOf<Map<String, Any>>()

            // Check all security aspects
            if (isRooted()) {
                threats.add(mapOf(
                    "code" to "ROOT_DETECTED",
                    "severity" to "high",
                    "message" to "Device root access detected"
                ))
            }

            if (isEmulator()) {
                threats.add(mapOf(
                    "code" to "EMULATOR_DETECTED",
                    "severity" to "medium",
                    "message" to "Running on emulator"
                ))
            }

            if (isDebuggerAttached()) {
                threats.add(mapOf(
                    "code" to "DEBUGGER_DETECTED",
                    "severity" to "critical",
                    "message" to "Debugger attached"
                ))
            }

            if (isHookingDetected()) {
                threats.add(mapOf(
                    "code" to "HOOKING_DETECTED",
                    "severity" to "critical",
                    "message" to "Hooking framework detected"
                ))
            }

            if (isDebuggable()) {
                threats.add(mapOf(
                    "code" to "DEBUG_BUILD",
                    "severity" to "low",
                    "message" to "App is debuggable"
                ))
            }

            val deviceInfo = hashMapOf<String, Any?>(
                "platform" to "android",
                "model" to Build.MODEL,
                "manufacturer" to Build.MANUFACTURER,
                "osVersion" to Build.VERSION.RELEASE,
                "sdkVersion" to Build.VERSION.SDK_INT,
                "appVersion" to packageInfo.versionName,
                "appVersionCode" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    packageInfo.longVersionCode
                } else {
                    @Suppress("DEPRECATION")
                    packageInfo.versionCode.toLong()
                },
                "packageName" to context.packageName,
                "isRooted" to isRooted(),
                "isEmulator" to isEmulator(),
                "isDebuggerAttached" to isDebuggerAttached(),
                "isHookingDetected" to isHookingDetected(),
                "isDebuggable" to isDebuggable(),
                "installSource" to getInstallSource(),
                "signatureSha256" to getSignatureSha256(),
                "securityPatch" to Build.VERSION.SECURITY_PATCH,
                "threats" to threats,
                "timestamp" to System.currentTimeMillis()
            )

            result.success(deviceInfo)
        } catch (e: Exception) {
            result.error("DEVICE_INFO_ERROR", e.message, null)
        }
    }

    // ==================== ROOT DETECTION ====================

    fun isRooted(): Boolean {
        return checkSuBinary() ||
                checkRootApps() ||
                checkMagisk() ||
                checkTestKeys() ||
                canExecuteSu() ||
                checkRootCloaking() ||
                nativeIsRooted()
    }

    private fun checkSuBinary(): Boolean {
        val paths = arrayOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/su", "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup",
            "/system/xbin/mu", "/data/local/xbin/su",
            "/data/local/bin/su", "/data/local/su",
            "/su/bin/su", "/magisk/.core/bin/su"
        )
        return paths.any { File(it).exists() }
    }

    private fun checkRootApps(): Boolean {
        val packages = arrayOf(
            "com.topjohnwu.magisk", "com.thirdparty.superuser",
            "eu.chainfire.supersu", "com.noshufou.android.su",
            "com.koushikdutta.superuser", "com.zachspong.temprootremovejb",
            "com.ramdroid.appquarantine", "com.formyhm.hideroot",
            "com.amphoras.hidemyroot", "com.saurik.substrate",
            "de.robv.android.xposed.installer", "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus"
        )
        return packages.any { pkg ->
            try {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
    }

    private fun checkMagisk(): Boolean {
        val magiskPaths = arrayOf(
            "/sbin/.magisk", "/cache/.disable_magisk",
            "/dev/.magisk.unblock", "/data/adb/magisk",
            "/data/adb/magisk.img", "/data/adb/magisk.db"
        )
        if (magiskPaths.any { File(it).exists() }) return true

        return try {
            val process = Runtime.getRuntime().exec("getprop")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val props = reader.readText()
            reader.close()
            props.contains("magisk") || props.contains("ro.magisk")
        } catch (_: Exception) {
            false
        }
    }

    private fun checkTestKeys(): Boolean {
        return Build.TAGS?.contains("test-keys") == true
    }

    private fun canExecuteSu(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", "su"))
            process.waitFor() == 0
        } catch (e: Exception) {
            false
        }
    }

    private fun checkRootCloaking(): Boolean {
        val cloakingApps = arrayOf(
            "com.devadvance.rootcloak", "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer", "com.saurik.substrate",
            "com.formyhm.hideroot"
        )
        return cloakingApps.any { pkg ->
            try {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
    }

    // ==================== EMULATOR DETECTION ====================

    fun isEmulator(): Boolean {
        return checkEmulatorBuild() || checkEmulatorHardware() || checkQemuProperties() || nativeIsEmulator()
    }

    private fun checkEmulatorBuild(): Boolean {
        return Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.MODEL.contains("google_sdk") ||
                Build.MODEL.lowercase().contains("droid4x") ||
                Build.MODEL.contains("Emulator") ||
                Build.MODEL.contains("Android SDK built for x86") ||
                Build.MANUFACTURER.contains("Genymotion") ||
                Build.HARDWARE.contains("goldfish") ||
                Build.HARDWARE.contains("ranchu") ||
                Build.HARDWARE.contains("vbox86") ||
                Build.PRODUCT.contains("sdk") ||
                Build.PRODUCT.contains("emulator") ||
                Build.PRODUCT.contains("simulator") ||
                Build.BOARD.lowercase().contains("nox") ||
                (Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic"))
    }

    private fun checkEmulatorHardware(): Boolean {
        val files = arrayOf(
            "/dev/socket/qemud", "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/sys/qemu_trace", "/system/bin/qemu-props"
        )
        return files.any { File(it).exists() }
    }

    private fun checkQemuProperties(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec("getprop")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val props = reader.readText()
            reader.close()
            props.contains("ro.kernel.qemu") ||
                    props.contains("ro.hardware.virtual") ||
                    props.contains("init.svc.qemud")
        } catch (e: Exception) {
            false
        }
    }

    // ==================== DEBUGGER DETECTION ====================

    fun isDebuggerAttached(): Boolean {
        return Debug.isDebuggerConnected() ||
                Debug.waitingForDebugger() ||
                checkJdwp() ||
                isBeingTraced() ||
                nativeIsDebuggerAttached()
    }

    private fun checkJdwp(): Boolean {
        return try {
            val threads = Thread.getAllStackTraces().keys
            threads.any { it.name.contains("JDWP", ignoreCase = true) }
        } catch (e: Exception) {
            false
        }
    }

    private fun isBeingTraced(): Boolean {
        return try {
            val statusFile = File("/proc/self/status")
            if (!statusFile.exists()) return false
            BufferedReader(FileReader(statusFile)).use { reader ->
                reader.lineSequence().forEach { line ->
                    if (line.startsWith("TracerPid:")) {
                        val pid = line.substringAfter(":").trim().toIntOrNull()
                        return pid != null && pid > 0
                    }
                }
            }
            false
        } catch (e: Exception) {
            false
        }
    }

    // ==================== HOOKING DETECTION ====================

    fun isHookingDetected(): Boolean {
        return checkXposed() || checkFrida() || checkSubstrate() || nativeIsHooked()
    }

    private fun checkXposed(): Boolean {
        try {
            Class.forName("de.robv.android.xposed.XposedBridge")
            return true
        } catch (_: ClassNotFoundException) {}

        val xposedFiles = arrayOf(
            "/system/framework/XposedBridge.jar",
            "/system/bin/app_process.orig",
            "/system/bin/app_process_xposed"
        )
        if (xposedFiles.any { File(it).exists() }) return true

        try {
            throw Exception()
        } catch (e: Exception) {
            for (element in e.stackTrace) {
                if (element.className.contains("xposed", ignoreCase = true)) {
                    return true
                }
            }
        }
        return false
    }

    private fun checkFrida(): Boolean {
        val fridaPaths = arrayOf(
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/sdcard/frida-server"
        )
        if (fridaPaths.any { File(it).exists() }) return true

        // Check Frida port
        if (checkPort(27042)) return true

        // Check loaded libraries
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val content = mapsFile.readText()
                if (content.contains("frida") || content.contains("gadget")) {
                    return true
                }
            }
        } catch (_: Exception) {}

        return false
    }

    private fun checkSubstrate(): Boolean {
        return try {
            context.packageManager.getPackageInfo("com.saurik.substrate", 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun checkPort(port: Int): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), 100)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    // ==================== SIGNATURE VERIFICATION ====================

    @Suppress("DEPRECATION", "PackageManagerGetSignatures")
    fun verifySignature(expectedSignatures: List<String>): Boolean {
        if (expectedSignatures.isEmpty()) return true

        val actualSignature = getSignatureSha256() ?: return false
        return expectedSignatures.any { expected ->
            expected.equals(actualSignature, ignoreCase = true)
        }
    }

    @Suppress("DEPRECATION", "PackageManagerGetSignatures")
    private fun getSignatureSha256(): String? {
        return try {
            val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
            } else {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES
                )
            }

            val signature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packageInfo.signingInfo?.apkContentsSigners?.firstOrNull()
            } else {
                packageInfo.signatures?.firstOrNull()
            }

            signature?.let {
                val md = MessageDigest.getInstance("SHA-256")
                val digest = md.digest(it.toByteArray())
                digest.joinToString("") { byte -> "%02X".format(byte) }
            }
        } catch (e: Exception) {
            null
        }
    }

    // ==================== UTILITY FUNCTIONS ====================

    private fun isDebuggable(): Boolean {
        return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }

    private fun getInstallSource(): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sourceInfo = context.packageManager.getInstallSourceInfo(context.packageName)
                sourceInfo.installingPackageName ?: "unknown"
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(context.packageName) ?: "unknown"
            }
        } catch (_: Exception) {
            "unknown"
        }
    }

    private fun runFullSecurityCheck(result: Result) {
        val threats = mutableListOf<Map<String, Any>>()
        
        if (isRooted()) {
            threats.add(mapOf("code" to "ROOT", "severity" to "high", "blocking" to true))
        }
        if (isEmulator()) {
            threats.add(mapOf("code" to "EMULATOR", "severity" to "medium", "blocking" to false))
        }
        if (isDebuggerAttached()) {
            threats.add(mapOf("code" to "DEBUGGER", "severity" to "critical", "blocking" to true))
        }
        if (isHookingDetected()) {
            threats.add(mapOf("code" to "HOOKING", "severity" to "critical", "blocking" to true))
        }
        if (isDebuggable()) {
            threats.add(mapOf("code" to "DEBUGGABLE", "severity" to "low", "blocking" to false))
        }

        val isSecure = threats.none { it["blocking"] == true }

        result.success(mapOf(
            "isSecure" to isSecure,
            "threats" to threats,
            "timestamp" to System.currentTimeMillis()
        ))
    }

    // ==================== NATIVE METHODS ====================

    private external fun nativeIsRooted(): Boolean
    private external fun nativeIsEmulator(): Boolean
    private external fun nativeIsDebuggerAttached(): Boolean
    private external fun nativeIsHooked(): Boolean

    private fun nativeIsRootedSafe(): Boolean = try { nativeIsRooted() } catch (_: Exception) { false }
    private fun nativeIsEmulatorSafe(): Boolean = try { nativeIsEmulator() } catch (_: Exception) { false }
    private fun nativeIsDebuggerAttachedSafe(): Boolean = try { nativeIsDebuggerAttached() } catch (_: Exception) { false }
    private fun nativeIsHookedSafe(): Boolean = try { nativeIsHooked() } catch (_: Exception) { false }
}
