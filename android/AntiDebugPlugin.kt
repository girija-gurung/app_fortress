package com.app.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import android.os.Process
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.InputStreamReader

/**
 * Anti-debugging protection for Android
 * 
 * Detects:
 * - Debugger attachment (JDWP)
 * - Ptrace (native debugging)
 * - Debug flags
 * - Tracing status
 * - Frida/Xposed debugging
 */
class AntiDebugPlugin(private val context: Context) {

    companion object {
        private const val CHANNEL_NAME = "com.app.security/antidebug"

        // TracerPid value when being traced
        private const val TRACED = 1
    }

    fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isDebuggerAttached" -> result.success(isDebuggerAttached())
            "isDebugBuild" -> result.success(isDebugBuild())
            "isBeingTraced" -> result.success(isBeingTraced())
            "runFullCheck" -> result.success(runFullAntiDebugCheck())
            else -> result.notImplemented()
        }
    }

    /**
     * Check if debugger is attached
     */
    fun isDebuggerAttached(): Boolean {
        return Debug.isDebuggerConnected() ||
                Debug.waitingForDebugger() ||
                checkJdwp() ||
                isBeingTraced()
    }

    /**
     * Check if app is debuggable build
     */
    fun isDebugBuild(): Boolean {
        return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }

    /**
     * Check if process is being traced (ptrace)
     */
    fun isBeingTraced(): Boolean {
        return try {
            val tracerPid = getTracerPid()
            tracerPid > 0
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Get TracerPid from /proc/self/status
     */
    private fun getTracerPid(): Int {
        return try {
            val statusFile = File("/proc/self/status")
            if (!statusFile.exists()) return 0

            BufferedReader(FileReader(statusFile)).use { reader ->
                reader.lineSequence().forEach { line ->
                    if (line.startsWith("TracerPid:")) {
                        val pid = line.substringAfter(":").trim().toIntOrNull()
                        return pid ?: 0
                    }
                }
            }
            0
        } catch (e: Exception) {
            0
        }
    }

    /**
     * Check for JDWP (Java Debug Wire Protocol)
     */
    private fun checkJdwp(): Boolean {
        return try {
            // Check for JDWP thread
            val threads = Thread.getAllStackTraces().keys
            threads.any { it.name.contains("JDWP", ignoreCase = true) }
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Run comprehensive anti-debug check
     */
    fun runFullAntiDebugCheck(): Map<String, Any> {
        val results = mutableMapOf<String, Any>()

        results["debugger_connected"] = Debug.isDebuggerConnected()
        results["waiting_for_debugger"] = Debug.waitingForDebugger()
        results["debug_build"] = isDebugBuild()
        results["being_traced"] = isBeingTraced()
        results["tracer_pid"] = getTracerPid()
        results["jdwp_active"] = checkJdwp()
        results["frida_detected"] = checkFridaDebugger()
        results["timing_anomaly"] = checkTimingAnomaly()

        val isDebugged = results.values.any { 
            when (it) {
                is Boolean -> it
                is Int -> it > 0
                else -> false
            }
        }
        results["is_debugged"] = isDebugged

        return results
    }

    /**
     * Check for Frida debugger specifically
     */
    private fun checkFridaDebugger(): Boolean {
        // Check for Frida server process
        try {
            val process = Runtime.getRuntime().exec("ps")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val output = reader.readText()
            reader.close()

            if (output.contains("frida") || output.contains("gum-js-loop")) {
                return true
            }
        } catch (e: Exception) {
            // Ignore
        }

        // Check for Frida's default port
        try {
            val socket = java.net.Socket()
            socket.connect(java.net.InetSocketAddress("127.0.0.1", 27042), 100)
            socket.close()
            return true
        } catch (e: Exception) {
            // Port not open, good
        }

        // Check loaded libraries for Frida
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val content = mapsFile.readText()
                if (content.contains("frida") || 
                    content.contains("gadget") ||
                    content.contains("gum-js")) {
                    return true
                }
            }
        } catch (e: Exception) {
            // Ignore
        }

        return false
    }

    /**
     * Timing-based debug detection
     * Debuggers slow down execution significantly
     */
    private fun checkTimingAnomaly(): Boolean {
        val iterations = 10000
        val maxExpectedNs = 5_000_000L // 5ms for 10k iterations

        val start = System.nanoTime()

        // Simple computation
        var sum = 0L
        for (i in 0 until iterations) {
            sum += i * i
        }

        val elapsed = System.nanoTime() - start

        // If took way longer than expected, might be debugged
        return elapsed > maxExpectedNs * 10
    }

    /**
     * Crash app if debugger detected (use with caution)
     */
    fun crashIfDebugged() {
        if (isDebuggerAttached()) {
            // Kill the process
            Process.killProcess(Process.myPid())
        }
    }

    /**
     * Continuous anti-debug monitoring
     */
    fun startAntiDebugMonitor(intervalMs: Long = 5000, onDetected: () -> Unit) {
        Thread {
            while (true) {
                try {
                    Thread.sleep(intervalMs)
                    if (isDebuggerAttached()) {
                        onDetected()
                    }
                } catch (e: InterruptedException) {
                    break
                }
            }
        }.apply {
            isDaemon = true
            start()
        }
    }
}
