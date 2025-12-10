package com.app.security

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.*
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Socket
import java.security.MessageDigest

/**
 * Production-grade security plugin for Flutter
 * 
 * Provides:
 * - Play Integrity API attestation
 * - Root detection
 * - Emulator detection
 * - Hooking framework detection
 * - Signature verification
 */
class IntegrityPlugin : FlutterPlugin, MethodChannel.MethodCallHandler {

    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())

    companion object {
        private const val CHANNEL_NAME = "com.app.security/integrity"
        
        // TODO: Replace with your Google Cloud project number
        private const val CLOUD_PROJECT_NUMBER = 0L
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, CHANNEL_NAME)
        channel.setMethodCallHandler(this)
        context = binding.applicationContext
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        scope.cancel()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "requestAttestation" -> {
                val nonce = call.argument<String>("nonce")
                if (nonce.isNullOrEmpty()) {
                    result.error("INVALID_ARGUMENT", "Nonce is required", null)
                    return
                }
                requestAttestation(nonce, result)
            }
            "getDeviceInfo" -> getDeviceInfo(result)
            "checkRoot" -> result.success(checkRoot())
            "checkEmulator" -> result.success(checkEmulator())
            "checkHooking" -> result.success(checkHooking())
            "verifySignature" -> {
                @Suppress("UNCHECKED_CAST")
                val expected = call.argument<List<String>>("expected_signatures") ?: emptyList()
                result.success(verifySignature(expected))
            }
            else -> result.notImplemented()
        }
    }

    // ========== Play Integrity API ==========

    private fun requestAttestation(nonce: String, result: MethodChannel.Result) {
        if (CLOUD_PROJECT_NUMBER == 0L) {
            result.error("CONFIGURATION_ERROR", "Cloud project number not configured", null)
            return
        }

        scope.launch {
            try {
                val integrityManager = IntegrityManagerFactory.create(context)
                
                val request = IntegrityTokenRequest.builder()
                    .setCloudProjectNumber(CLOUD_PROJECT_NUMBER)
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
                            "package_name" to context.packageName,
                            "sdk_version" to Build.VERSION.SDK_INT
                        )
                    )
                    result.success(resultMap)
                }

                tokenResponse.addOnFailureListener { e ->
                    val errorCode = when {
                        e.message?.contains("API_NOT_AVAILABLE") == true -> "SERVICE_UNAVAILABLE"
                        e.message?.contains("NETWORK") == true -> "NETWORK_ERROR"
                        e.message?.contains("TOO_MANY_REQUESTS") == true -> "RATE_LIMITED"
                        else -> "TOKEN_ERROR"
                    }
                    result.error(errorCode, e.message, null)
                }

            } catch (e: Exception) {
                result.error("TOKEN_ERROR", e.message, null)
            }
        }
    }

    // ========== Device Info ==========

    @SuppressLint("HardwareIds")
    private fun getDeviceInfo(result: MethodChannel.Result) {
        try {
            val packageInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNATURES
            )

            val isRooted = checkRoot()
            val isEmulator = checkEmulator()
            val hookingDetected = checkHooking()
            val installSource = getInstallSource()
            val certificateSha256 = getSignatureSha256()

            val rootIndicators = mutableListOf<String>()
            if (checkSuBinary()) rootIndicators.add("su_binary")
            if (checkRootApps()) rootIndicators.add("root_apps")
            if (checkMagisk()) rootIndicators.add("magisk")
            if (checkTestKeys()) rootIndicators.add("test_keys")

            val deviceInfo = hashMapOf<String, Any?>(
                "platform" to "android",
                "model" to Build.MODEL,
                "manufacturer" to Build.MANUFACTURER,
                "os_version" to Build.VERSION.RELEASE,
                "app_version" to packageInfo.versionName,
                "app_version_code" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    packageInfo.longVersionCode.toInt()
                } else {
                    @Suppress("DEPRECATION")
                    packageInfo.versionCode
                },
                "package_name" to context.packageName,
                "is_rooted" to isRooted,
                "is_emulator" to isEmulator,
                "hooking_detected" to hookingDetected,
                "is_debuggable" to isDebuggable(),
                "install_source" to installSource,
                "timestamp" to System.currentTimeMillis(),
                "platform_info" to hashMapOf(
                    "security_patch" to Build.VERSION.SECURITY_PATCH,
                    "build_fingerprint" to Build.FINGERPRINT,
                    "bootloader_unlocked" to isBootloaderUnlocked(),
                    "debug_build" to isDebugBuild(),
                    "api_level" to Build.VERSION.SDK_INT,
                    "abi" to Build.SUPPORTED_ABIS.firstOrNull(),
                    "certificate_sha256" to certificateSha256,
                    "root_indicators" to rootIndicators
                )
            )

            result.success(deviceInfo)
        } catch (e: Exception) {
            result.error("DEVICE_INFO_ERROR", e.message, null)
        }
    }

    // ========== Root Detection ==========

    private fun checkRoot(): Boolean {
        return checkSuBinary() ||
                checkRootApps() ||
                checkMagisk() ||
                checkTestKeys() ||
                canExecuteSu() ||
                checkRootCloaking()
    }

    private fun checkSuBinary(): Boolean {
        val paths = arrayOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup",
            "/system/xbin/mu",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/magisk/.core/bin/su"
        )
        return paths.any { File(it).exists() }
    }

    private fun checkRootApps(): Boolean {
        val packages = arrayOf(
            "com.topjohnwu.magisk",
            "com.thirdparty.superuser",
            "eu.chainfire.supersu",
            "com.noshufou.android.su",
            "com.koushikdutta.superuser",
            "com.zachspong.temprootremovejb",
            "com.ramdroid.appquarantine",
            "com.formyhm.hideroot",
            "com.amphoras.hidemyroot",
            "com.saurik.substrate",
            "de.robv.android.xposed.installer",
            "com.devadvance.rootcloak",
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
        // Check for Magisk files
        val magiskPaths = arrayOf(
            "/sbin/.magisk",
            "/cache/.disable_magisk",
            "/dev/.magisk.unblock",
            "/data/adb/magisk",
            "/data/adb/magisk.img",
            "/data/adb/magisk.db"
        )
        if (magiskPaths.any { File(it).exists() }) return true

        // Check for Magisk props
        try {
            val process = Runtime.getRuntime().exec("getprop")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val props = reader.readText()
            reader.close()
            
            if (props.contains("magisk") || 
                props.contains("ro.magisk") ||
                props.contains("init.svc.magisk")) {
                return true
            }
        } catch (_: Exception) {}

        return false
    }

    private fun checkTestKeys(): Boolean {
        val buildTags = Build.TAGS
        return buildTags?.contains("test-keys") == true
    }

    private fun canExecuteSu(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", "su"))
            val result = process.waitFor()
            result == 0
        } catch (e: Exception) {
            false
        }
    }

    private fun checkRootCloaking(): Boolean {
        // Check for root cloaking apps
        val cloakingApps = arrayOf(
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "com.saurik.substrate",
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

    // ========== Emulator Detection ==========

    private fun checkEmulator(): Boolean {
        return checkEmulatorBuild() ||
                checkEmulatorHardware() ||
                checkQemuProperties()
    }

    private fun checkEmulatorBuild(): Boolean {
        return Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.FINGERPRINT.contains("test-keys") ||
                Build.MODEL.contains("google_sdk") ||
                Build.MODEL.lowercase().contains("droid4x") ||
                Build.MODEL.contains("Emulator") ||
                Build.MODEL.contains("Android SDK built for x86") ||
                Build.MANUFACTURER.contains("Genymotion") ||
                Build.HARDWARE.contains("goldfish") ||
                Build.HARDWARE.contains("ranchu") ||
                Build.HARDWARE.contains("vbox86") ||
                Build.PRODUCT.contains("sdk") ||
                Build.PRODUCT.contains("google_sdk") ||
                Build.PRODUCT.contains("sdk_x86") ||
                Build.PRODUCT.contains("vbox86p") ||
                Build.PRODUCT.contains("emulator") ||
                Build.PRODUCT.contains("simulator") ||
                Build.BOARD.lowercase().contains("nox") ||
                Build.BOOTLOADER.lowercase().contains("nox") ||
                Build.SERIAL.contains("nox") ||
                Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic")
    }

    private fun checkEmulatorHardware(): Boolean {
        val files = arrayOf(
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/sys/qemu_trace",
            "/system/bin/qemu-props"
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
                    props.contains("qemu.hw.mainkeys") ||
                    props.contains("init.svc.qemud") ||
                    props.contains("init.svc.qemu-props")
        } catch (e: Exception) {
            false
        }
    }

    // ========== Hooking Detection ==========

    private fun checkHooking(): Boolean {
        return checkXposed() ||
                checkFrida() ||
                checkSubstrate()
    }

    private fun checkXposed(): Boolean {
        // Check for Xposed Framework
        try {
            Class.forName("de.robv.android.xposed.XposedBridge")
            return true
        } catch (_: ClassNotFoundException) {}

        // Check for Xposed files
        val xposedFiles = arrayOf(
            "/system/framework/XposedBridge.jar",
            "/system/bin/app_process.orig",
            "/system/bin/app_process_xposed",
            "/data/data/de.robv.android.xposed.installer",
            "/data/data/io.va.exposed"
        )
        if (xposedFiles.any { File(it).exists() }) return true

        // Check stack trace
        try {
            throw Exception()
        } catch (e: Exception) {
            for (element in e.stackTrace) {
                if (element.className.contains("xposed") ||
                    element.className.contains("XposedBridge")) {
                    return true
                }
            }
        }

        return false
    }

    private fun checkFrida(): Boolean {
        // Check for Frida server
        val fridaPaths = arrayOf(
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/sdcard/frida-server",
            "/system/bin/frida-server",
            "/system/xbin/frida-server"
        )
        if (fridaPaths.any { File(it).exists() }) return true

        // Check for Frida port (default 27042)
        if (checkPort(27042)) return true

        // Check for frida-gadget in loaded libraries
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val content = mapsFile.readText()
                if (content.contains("frida") || content.contains("gadget")) {
                    return true
                }
            }
        } catch (_: Exception) {}

        // Check native libraries
        val nativeLibraries = try {
            val field = ClassLoader::class.java.getDeclaredField("nativeLibraryDirectories")
            field.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            val dirs = field.get(context.classLoader) as? List<File>
            dirs?.flatMap { it.listFiles()?.toList() ?: emptyList() } ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
        
        if (nativeLibraries.any { it.name.contains("frida") }) return true

        return false
    }

    private fun checkSubstrate(): Boolean {
        // Check for Substrate files
        val substratePaths = arrayOf(
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/data/data/com.saurik.substrate"
        )
        if (substratePaths.any { File(it).exists() }) return true

        // Check if Substrate package is installed
        return try {
            context.packageManager.getPackageInfo("com.saurik.substrate", 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun checkPort(port: Int): Boolean {
        return try {
            Socket("127.0.0.1", port).use { true }
        } catch (_: Exception) {
            false
        }
    }

    // ========== Signature Verification ==========

    @Suppress("DEPRECATION")
    private fun verifySignature(expectedSignatures: List<String>): Boolean {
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

    // ========== Utility Functions ==========

    private fun isDebuggable(): Boolean {
        return (context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }

    private fun isDebugBuild(): Boolean {
        return Build.TYPE == "userdebug" || Build.TYPE == "eng"
    }

    private fun isBootloaderUnlocked(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec("getprop ro.boot.verifiedbootstate")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val state = reader.readLine()?.trim()
            reader.close()
            state == "orange"
        } catch (_: Exception) {
            false
        }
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
}
