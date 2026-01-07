package com.app.fortress.security

import android.content.Context
import java.io.File

/**
 * PRODUCTION-GRADE ROOT DETECTOR
 */
class RootDetector(
    private val context: Context,
    private val nativeCheck: () -> Boolean
) {
    fun isRooted(): Boolean {
        return checkSuBinary() || 
               checkRootApps() || 
               checkMagisk() ||
               checkKernelSU() ||
               checkRootCloaking() ||
               checkRWSystem() ||
               checkSuExists() ||
               nativeCheck()
    }

    private fun checkSuBinary(): Boolean {
        val paths = arrayOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
            "/system/bin/.ext/.su", "/system/usr/we-need-root/su-backup",
            "/system/xbin/mu", "/data/local/xbin/su", "/data/local/bin/su",
            "/data/local/su", "/su/bin/su", "/magisk/.core/bin/su",
            "/system/bin/failsafe/su", "/data/local/tmp/su"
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
            "me.phh.superuser",
            "io.github.vvb2060.magisk"
        )
        return packages.any { isPackageInstalled(it) }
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
            val reader = java.io.BufferedReader(java.io.InputStreamReader(process.inputStream))
            val props = reader.readText()
            reader.close()
            process.waitFor()
            props.contains("magisk", ignoreCase = true)
        } catch (_: Exception) { false }
    }

    private fun checkKernelSU(): Boolean {
        val indicators = arrayOf("/data/adb/ksu", "/data/adb/ksud")
        return indicators.any { File(it).exists() } || isPackageInstalled("me.weishu.kernelsu")
    }

    private fun checkRootCloaking(): Boolean {
        val cloakingApps = arrayOf(
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "com.formyhm.hideroot",
            "com.amphoras.hidemyroot",
            "com.saurik.substrate"
        )
        return cloakingApps.any { isPackageInstalled(it) }
    }

    private fun checkRWSystem(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec("mount")
            val reader = java.io.BufferedReader(java.io.InputStreamReader(process.inputStream))
            var isSystemRW = false
            reader.forEachLine { line ->
                if (line.contains(" /system ") && line.contains(" rw,")) {
                    isSystemRW = true
                }
            }
            reader.close()
            process.waitFor()
            isSystemRW
        } catch (_: Exception) { false }
    }

    private fun checkSuExists(): Boolean {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("which", "su"))
            p.waitFor() == 0
        } catch (e: Exception) { false }
    }

    private fun isPackageInstalled(packageName: String): Boolean {
        return try {
            context.packageManager.getPackageInfo(packageName, 0)
            true
        } catch (e: Exception) { false }
    }
}
