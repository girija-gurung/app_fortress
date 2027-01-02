package com.app.fortress.pin.integrity

import android.os.Build
import android.os.Debug
import java.io.File

/**
 * What the on-device checks found (design note §11.3). Each flag is a heuristic: a determined
 * attacker can hide from all of them, so this complements server-side attestation, it does not
 * replace it.
 */
internal data class IntegrityReport(
    val rooted: Boolean,
    val emulator: Boolean,
    val debugger: Boolean,
    val hooked: Boolean,
) {
    val anySignal: Boolean get() = rooted || emulator || debugger || hooked
}

/**
 * One probe per signal, so tests can fake each one. Implementations must not log, call the
 * network (§11.4) or query the package manager.
 */
internal interface IntegrityProbes {
    fun rooted(): Boolean
    fun emulator(): Boolean

    /**
     * A debugger attached or awaited. Deliberately not the host's FLAG_DEBUGGABLE: banks build
     * their own debug apps against the release SDK, and re-packaged debuggable apps are caught
     * server-side by Play Integrity (not PLAY_RECOGNIZED).
     */
    fun debugger(): Boolean
    fun hooked(): Boolean
}

internal object DeviceIntegrity {

    /** Runs every probe. A probe that throws counts as "not detected", never as a crash. */
    fun check(probes: IntegrityProbes = AndroidIntegrityProbes) =
        IntegrityReport(
            rooted = safe { probes.rooted() },
            emulator = safe { probes.emulator() },
            debugger = safe { probes.debugger() },
            hooked = safe { probes.hooked() },
        )
}

/** The real checks. Each one catches its own errors and returns false on error. */
internal object AndroidIntegrityProbes : IntegrityProbes {

    private val SU_PATHS = arrayOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sd/xbin/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/su/bin/su",
    )
    private val EMULATOR_HARDWARE = setOf("goldfish", "ranchu")
    private val EMULATOR_NAMES = arrayOf("sdk_gphone", "google_sdk", "Android SDK built for", "Emulator")
    private val HOOK_MARKERS = arrayOf("frida", "gadget", "xposed", "lsposed", "substrate")
    private const val XPOSED_BRIDGE = "de.robv.android.xposed.XposedBridge"

    override fun rooted(): Boolean =
        SU_PATHS.any { path -> safe { File(path).exists() } } ||
            safe { Build.TAGS.orEmpty().contains("test-keys") }

    override fun emulator(): Boolean =
        safe { Build.HARDWARE.orEmpty() in EMULATOR_HARDWARE } ||
            safe {
                val fingerprint = Build.FINGERPRINT.orEmpty()
                fingerprint.startsWith("generic") || fingerprint.startsWith("unknown")
            } ||
            safe {
                val model = Build.MODEL.orEmpty()
                val product = Build.PRODUCT.orEmpty()
                EMULATOR_NAMES.any {
                    model.contains(it, ignoreCase = true) || product.contains(it, ignoreCase = true)
                }
            } ||
            safe { Build.MANUFACTURER.orEmpty().contains("Genymotion", ignoreCase = true) } ||
            safe { File("/dev/qemu_pipe").exists() }

    override fun debugger(): Boolean =
        safe { Debug.isDebuggerConnected() } || safe { Debug.waitingForDebugger() }

    override fun hooked(): Boolean =
        safe {
            File("/proc/self/maps").useLines { lines ->
                lines.any { line -> HOOK_MARKERS.any { line.contains(it, ignoreCase = true) } }
            }
        } ||
            safe {
                // initialize = false: finding the class is enough, never run its static code.
                Class.forName(XPOSED_BRIDGE, false, AndroidIntegrityProbes::class.java.classLoader)
                true
            }
}

/** Errors (I/O, security, missing classes...) mean "not detected". */
private inline fun safe(check: () -> Boolean): Boolean =
    try {
        check()
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }
