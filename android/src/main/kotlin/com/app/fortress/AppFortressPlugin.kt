package com.app.fortress

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.view.View
import android.view.WindowManager
import android.util.Log
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import com.app.fortress.security.*
import java.security.MessageDigest
import android.os.Build

/**
 * AppFortressPlugin - Production-Grade Security Plugin for Flutter
 *
 * Facade class that orchestrates security checks by delegating to specialized detectors.
 * 
 * Architecture:
 * - AppFortressPlugin (Controller/Facade)
 *   -> EmulatorDetector (Domain Logic)
 *   -> RootDetector (Domain Logic)
 *   -> ProxyDetector (Domain Logic)
 *   -> VpnDetector (Domain Logic)
 *   -> DebuggerDetector (Domain Logic)
 *   -> AccessibilityServiceDetector (Domain Logic)
 *   -> Native C Layer (Low-level Checks)
 */
class AppFortressPlugin : FlutterPlugin, MethodCallHandler, ActivityAware {

    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private var activity: Activity? = null
    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private var nativeLibLoaded = false
    private var screenProtectionEnabled = false
    private var overlayProtectionEnabled = false

    // PIN module: its own channel and views (com.app.fortress.pin)
    private val pinChannel = com.app.fortress.pin.flutter.PinChannel()

    // Detectors
    private lateinit var emulatorDetector: EmulatorDetector
    private lateinit var rootDetector: RootDetector
    private lateinit var proxyDetector: ProxyDetector
    private lateinit var vpnDetector: VpnDetector
    private lateinit var debuggerDetector: DebuggerDetector
    private lateinit var developerOptionsDetector: DeveloperOptionsDetector
    private lateinit var accessibilityServiceDetector: AccessibilityServiceDetector
    private var integrityTokenProvider: StandardIntegrityTokenProvider? = null

    companion object {
        private const val TAG = "AppFortress"
        private const val CHANNEL_NAME = "com.app.fortress/security"
        var cloudProjectNumber: Long = 0L

        // Trusted install sources
        // Each one needs a <package> entry in the manifest's <queries>.
        private val TRUSTED_INSTALLERS = setOf(
            "com.android.vending", "com.amazon.venezia", "com.huawei.appmarket",
            "com.sec.android.app.samsungapps", "com.oppo.market", "com.xiaomi.mipicks"
        )
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, CHANNEL_NAME)
        channel.setMethodCallHandler(this)
        context = binding.applicationContext
        loadNativeLibrary()
        initializeDetectors()
        pinChannel.attach(binding)
    }

    private fun loadNativeLibrary() {
        try {
            System.loadLibrary("app_fortress_native")
            nativeLibLoaded = true
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "Failed to load native library", e)
            nativeLibLoaded = false
        }
    }

    private fun initializeDetectors() {
        // Initialize detectors with Dependency Injection for native checks
        emulatorDetector = EmulatorDetector(context) { nativeCheck { nativeIsEmulator() } }
        rootDetector = RootDetector(context) { nativeCheck { nativeIsRooted() } }
        proxyDetector = ProxyDetector(context) { nativeCheck { nativeIsProxyEnabled() } }
        vpnDetector = VpnDetector(context) { nativeCheck { nativeIsVpnActive() } }
        developerOptionsDetector = DeveloperOptionsDetector(context)
        accessibilityServiceDetector = AccessibilityServiceDetector(context) { packageName ->
            getInstallSource(packageName) in TRUSTED_INSTALLERS
        }
        debuggerDetector = DebuggerDetector(
            context,
            nativeCheck = { nativeCheck { nativeIsDebuggerAttached() } },
            nativeHookCheck = { nativeCheck { nativeIsHooked() } }
        )
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        pinChannel.detach()
        scope.cancel()
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        when (call.method) {
            "configure" -> {
                cloudProjectNumber = (call.argument<Number>("cloudProjectNumber"))?.toLong() ?: 0L
                integrityTokenProvider = null
                result.success(true)
            }
            "requestAttestation" -> {
                val nonce = call.argument<String>("nonce")
                if (nonce != null) {
                    requestAttestation(nonce, result)
                } else {
                    result.error("INVALID_ARGUMENT", "Nonce is required", null)
                }
            }
            "prepareIntegrityToken" -> withIntegrityTokenProvider(result) { result.success(null) }
            "requestIntegrityToken" -> {
                val requestHash = call.argument<String>("requestHash")
                if (requestHash != null) {
                    requestIntegrityToken(requestHash, result)
                } else {
                    result.error("INVALID_ARGUMENT", "Request hash is required", null)
                }
            }
            "getDeviceSecurityInfo", "runFullSecurityCheck" -> {
                scope.launch {
                    runFullSecurityCheck(result)
                }
            }
            "isRooted" -> result.success(rootDetector.isRooted())
            "isEmulator" -> result.success(emulatorDetector.isEmulator())
            "isDebuggerAttached" -> result.success(debuggerDetector.isDebuggerAttached())
            "isHookingDetected" -> result.success(debuggerDetector.isHookingDetected())
            "isDeveloperOptionsEnabled" ->
                result.success(developerOptionsDetector.isDeveloperOptionsEnabled())
            "isAdbEnabled" -> result.success(developerOptionsDetector.isAdbEnabled())
            "getAndroidId" -> {
                 val androidId = android.provider.Settings.Secure.getString(
                     context.contentResolver, 
                     android.provider.Settings.Secure.ANDROID_ID
                 )
                 result.success(androidId)
            }
            "verifySignature" -> {
                @Suppress("UNCHECKED_CAST")
                val expected = call.argument<List<String>>("expectedSignatures") ?: emptyList()
                result.success(verifySignature(expected))
            }
            "getPlatformVersion" -> result.success("Android ${Build.VERSION.RELEASE}")
            "isFromTrustedSource" -> result.success(getInstallSource() in TRUSTED_INSTALLERS)
            "getSignature" -> result.success(getSignatureSha256())
            "isProxyEnabled" -> result.success(proxyDetector.isProxyEnabled())
            "isVpnActive" -> result.success(vpnDetector.isVpnActive())
            "enableScreenProtection" -> result.success(setScreenProtection(true))
            "disableScreenProtection" -> result.success(setScreenProtection(false))
            "enableOverlayProtection" -> result.success(setOverlayProtection(true))
            "disableOverlayProtection" -> result.success(setOverlayProtection(false))
            "getUntrustedAccessibilityServices" ->
                result.success(accessibilityServiceDetector.untrustedServices())
            else -> result.notImplemented()
        }
    }

    private fun setScreenProtection(enabled: Boolean): Boolean {
        screenProtectionEnabled = enabled
        val currentActivity = activity ?: return false
        return try {
            if (enabled) {
                currentActivity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                currentActivity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to toggle screen protection", e)
            false
        }
    }

    private fun setOverlayProtection(enabled: Boolean): Boolean {
        overlayProtectionEnabled = enabled
        val window = activity?.window ?: return false
        return try {
            // First, because hiding overlays fails if the app removed its permission.
            window.decorView.filterTouchesWhenObscured = enabled
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                window.decorView.setAccessibilityDataSensitive(
                    if (enabled) View.ACCESSIBILITY_DATA_SENSITIVE_YES
                    else View.ACCESSIBILITY_DATA_SENSITIVE_AUTO
                )
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                window.setHideOverlayWindows(enabled)
            }
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to toggle overlay protection", e)
            false
        }
    }

    /** Window settings are lost when Android recreates the activity. */
    private fun attachActivity(newActivity: Activity) {
        activity = newActivity
        if (screenProtectionEnabled) setScreenProtection(true)
        if (overlayProtectionEnabled) setOverlayProtection(true)
    }

    private fun withIntegrityTokenProvider(
        result: Result,
        onReady: (StandardIntegrityTokenProvider) -> Unit
    ) {
        integrityTokenProvider?.let { return onReady(it) }
        if (cloudProjectNumber == 0L) {
            result.error("CONFIG_ERROR", "Cloud Project Number not configured", null)
            return
        }
        val request = PrepareIntegrityTokenRequest.builder()
            .setCloudProjectNumber(cloudProjectNumber)
            .build()
        IntegrityManagerFactory.createStandard(context)
            .prepareIntegrityToken(request)
            .addOnSuccessListener { provider ->
                integrityTokenProvider = provider
                onReady(provider)
            }
            .addOnFailureListener { e -> result.error("ATTESTATION_FAILED", e.message, null) }
    }

    private fun requestIntegrityToken(requestHash: String, result: Result, retry: Boolean = true) {
        withIntegrityTokenProvider(result) { provider ->
            val request = StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()
            provider.request(request)
                .addOnSuccessListener { response -> result.success(response.token()) }
                .addOnFailureListener { e ->
                    // A provider expires after some hours.
                    val expired = e is StandardIntegrityException &&
                        e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID
                    if (expired && retry) {
                        integrityTokenProvider = null
                        requestIntegrityToken(requestHash, result, retry = false)
                    } else {
                        result.error("ATTESTATION_FAILED", e.message, null)
                    }
                }
        }
    }

    private fun requestAttestation(nonce: String, result: Result) {
        if (cloudProjectNumber == 0L) {
            result.error("CONFIG_ERROR", "Cloud Project Number not configured", null)
            return
        }

        try {
            // Classic Play Integrity request. The nonce must come from the server
            // (base64 URL-safe, no wrap, 16-500 characters); it is passed through unchanged.
            val request = IntegrityTokenRequest.builder()
                .setNonce(nonce)
                .setCloudProjectNumber(cloudProjectNumber)
                .build()
            // Listeners run on the main thread, where Flutter results must be sent.
            IntegrityManagerFactory.create(context)
                .requestIntegrityToken(request)
                .addOnSuccessListener { response ->
                    // Keep response shape compatible with AttestationResult.fromMap().
                    result.success(
                        mapOf(
                            "token" to response.token(),
                            "platform" to "android",
                            "timestamp" to System.currentTimeMillis(),
                            "metadata" to mapOf(
                                "cloudProjectNumber" to cloudProjectNumber,
                                "nonceLength" to nonce.length
                            )
                        )
                    )
                }
                .addOnFailureListener { e ->
                    result.error("ATTESTATION_FAILED", e.message, null)
                }
        } catch (e: Exception) {
            result.error("ATTESTATION_FAILED", e.message, null)
        }
    }

    private suspend fun runFullSecurityCheck(result: Result) = withContext(Dispatchers.Default) {
        try {
            val threats = mutableListOf<Map<String, Any>>()
            
            // Collect status from detectors
            val isRooted = rootDetector.isRooted()
            val isEmulator = emulatorDetector.isEmulator()
            val isDebuggerAttached = debuggerDetector.isDebuggerAttached()
            val isHookingDetected = debuggerDetector.isHookingDetected()
            val isDebuggable = isDebuggable()
            val isProxyEnabled = proxyDetector.isProxyEnabled()
            val isVpnActive = vpnDetector.isVpnActive()
            val isDeveloperOptionsEnabled = developerOptionsDetector.isDeveloperOptionsEnabled()
            val isAdbEnabled = developerOptionsDetector.isAdbEnabled()
            val untrustedAccessibilityServices = accessibilityServiceDetector.untrustedServices()

            // Run all checks using delegated detectors
            if (isRooted) {
                threats.add(mapOf("code" to "ROOT_DETECTED", "severity" to "high", "blocking" to true,
                    "message" to "Device is rooted"))
            }
            if (isEmulator) {
                threats.add(mapOf("code" to "EMULATOR_DETECTED", "severity" to "medium", "blocking" to false,
                    "message" to "Running on emulator"))
            }
            if (isDebuggerAttached) {
                threats.add(mapOf("code" to "DEBUGGER_DETECTED", "severity" to "critical", "blocking" to true,
                    "message" to "Debugger attached"))
            }
            if (isHookingDetected) {
                threats.add(mapOf("code" to "HOOKING_DETECTED", "severity" to "critical", "blocking" to true,
                    "message" to "Hooking framework detected"))
            }
            if (isDebuggable) {
                threats.add(mapOf("code" to "DEBUG_BUILD", "severity" to "low", "blocking" to false,
                    "message" to "Debug build"))
            }
            if (isProxyEnabled) {
                threats.add(mapOf("code" to "PROXY_DETECTED", "severity" to "high", "blocking" to true,
                    "message" to "HTTP proxy enabled"))
            }
            if (isVpnActive) {
                threats.add(mapOf("code" to "VPN_DETECTED", "severity" to "medium", "blocking" to false,
                    "message" to "VPN connection active"))
            }
            if (isDeveloperOptionsEnabled) {
                threats.add(
                    mapOf(
                        "code" to "DEVELOPER_OPTIONS_ENABLED",
                        "severity" to "medium",
                        "blocking" to false,
                        "message" to "Developer options are enabled"
                    )
                )
            }
            if (isAdbEnabled) {
                threats.add(
                    mapOf(
                        "code" to "ADB_ENABLED",
                        "severity" to "high",
                        "blocking" to false,
                        "message" to "USB debugging (ADB) is enabled"
                    )
                )
            }
            if (untrustedAccessibilityServices.isNotEmpty()) {
                threats.add(
                    mapOf(
                        "code" to "UNTRUSTED_ACCESSIBILITY_SERVICE",
                        "severity" to "high",
                        "blocking" to false,
                        "message" to "Untrusted accessibility service enabled: " +
                            untrustedAccessibilityServices.joinToString()
                    )
                )
            }

            val installer = getInstallSource()
            if (installer !in TRUSTED_INSTALLERS && installer != "unknown") {
                 threats.add(mapOf("code" to "UNTRUSTED_INSTALL_SOURCE", "severity" to "low", "blocking" to false,
                    "message" to "Installed from untrusted source: $installer"))
            }
            
            val packageInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packageInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                packageInfo.versionCode.toLong()
            }

            val response = mapOf(
                "platform" to "android",
                "model" to Build.MODEL,
                "manufacturer" to Build.MANUFACTURER,
                "osVersion" to Build.VERSION.RELEASE,
                "sdkVersion" to Build.VERSION.SDK_INT,
                "appVersion" to packageInfo.versionName,
                "appVersionCode" to versionCode,
                "packageName" to context.packageName,
                "isRooted" to isRooted,
                "isEmulator" to isEmulator,
                "isDebuggerAttached" to isDebuggerAttached,
                "isHookingDetected" to isHookingDetected,
                "isDebuggable" to isDebuggable,
                "isProxyEnabled" to isProxyEnabled,
                "isVpnActive" to isVpnActive,
                "isDeveloperOptionsEnabled" to isDeveloperOptionsEnabled,
                "isAdbEnabled" to isAdbEnabled,
                "isUntrustedAccessibilityServiceEnabled" to untrustedAccessibilityServices.isNotEmpty(),
                "installSource" to installer,
                "isFromTrustedSource" to (installer in TRUSTED_INSTALLERS),
                "signatureSha256" to getSignatureSha256(),
                "securityPatch" to Build.VERSION.SECURITY_PATCH,
                "threats" to threats,
                "isSecure" to threats.none { it["blocking"] == true },
                "timestamp" to System.currentTimeMillis()
            )

            withContext(Dispatchers.Main) {
                result.success(response)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Security check failed", e)
            withContext(Dispatchers.Main) {
                result.error("SECURITY_CHECK_FAILED", e.message, null)
            }
        }
    }

    // ==================== UTILITY FUNCTIONS (Remaining in Plugin) ====================

    private fun isDebuggable(): Boolean {
        return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }

    private fun verifySignature(expectedSignatures: List<String>): Boolean {
        Log.d(TAG, "verifySignature called with expected: $expectedSignatures")
        if (expectedSignatures.isEmpty()) {
            Log.d(TAG, "verifySignature: Expected signatures list is empty, returning true")
            return true
        }
        val actualSignature = getSignatureSha256()
        Log.d(TAG, "verifySignature: Fetched actual signature: $actualSignature")
        
        if (actualSignature == null) {
            Log.e(TAG, "verifySignature: Failed to retrieve actual signature, returning false")
            return false
        }

        val result = expectedSignatures.any { expected ->
            val normalizedExpected = expected.replace(":", "")
            val isMatch = normalizedExpected.equals(actualSignature, ignoreCase = true)
            Log.d(TAG, "verifySignature: Comparing '$normalizedExpected' vs '$actualSignature' -> Match: $isMatch")
            isMatch
        }
        
        Log.d(TAG, "verifySignature: Final Verification Result: $result")
        return result
    }

    @Suppress("DEPRECATION", "PackageManagerGetSignatures")
    private fun getSignatureSha256(): String? {
        Log.d(TAG, "getSignatureSha256 called")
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

            if (signature == null) {
                 Log.e(TAG, "getSignatureSha256: Signature object is null in PackageInfo")
            }

            signature?.let {
                val md = MessageDigest.getInstance("SHA-256")
                val digest = md.digest(it.toByteArray())
                val hexSignature = digest.joinToString("") { byte -> "%02X".format(byte) }
                Log.d(TAG, "getSignatureSha256: Computed SHA-256: $hexSignature")
                hexSignature
            }
        } catch (e: Exception) {
            Log.e(TAG, "getSignatureSha256: Error computing signature", e)
            null
        }
    }

    private fun getInstallSource(packageName: String = context.packageName): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.getInstallSourceInfo(packageName)
                    .installingPackageName ?: "unknown"
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(packageName) ?: "unknown"
            }
        } catch (_: Exception) {
            "unknown"
        }
    }

    // ==================== NATIVE METHODS (JNI Bridge) ====================

    private external fun nativeIsRooted(): Boolean
    private external fun nativeIsEmulator(): Boolean
    private external fun nativeIsDebuggerAttached(): Boolean
    private external fun nativeIsHooked(): Boolean
    private external fun nativeIsProxyEnabled(): Boolean
    private external fun nativeIsVpnActive(): Boolean

    private inline fun nativeCheck(check: () -> Boolean): Boolean {
        return if (nativeLibLoaded) {
            try {
                check()
            } catch (e: UnsatisfiedLinkError) {
                false
            }
        } else false
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        attachActivity(binding.activity)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        attachActivity(binding.activity)
    }

    override fun onDetachedFromActivity() {
        activity = null
    }
}
