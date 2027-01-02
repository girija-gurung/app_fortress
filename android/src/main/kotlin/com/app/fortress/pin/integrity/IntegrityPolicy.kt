package com.app.fortress.pin.integrity

import com.app.fortress.BuildConfig

internal enum class IntegrityOperation { SET, CHANGE, RESET, VIEW }

/**
 * The fixed policy (design note §11.3). Integrators cannot relax it; `strictDeviceIntegrity` can
 * only make it stricter.
 * - View: blocked on any signal (block is mandatory for PIN View).
 * - Set / Change / Reset: blocked on a debugger or hooking framework; allowed on a rooted device
 *   or an emulator.
 * - strict: blocked on any signal, for every operation.
 */
internal object IntegrityPolicy {

    fun blocks(operation: IntegrityOperation, report: IntegrityReport, strict: Boolean): Boolean =
        if (strict || operation == IntegrityOperation.VIEW) {
            report.anySignal
        } else {
            report.debugger || report.hooked
        }
}

/**
 * Runs the checks and applies [IntegrityPolicy]. Enforced only in release builds of the SDK
 * ([ENFORCE_DEVICE_INTEGRITY], ), so the debug test app works
 * on an emulator with a debugger attached.
 */
internal class IntegrityGuard(
    private val strict: Boolean,
    private val probes: IntegrityProbes = AndroidIntegrityProbes,
    private val enforce: Boolean = ENFORCE_DEVICE_INTEGRITY,
) {

    /** True if [operation] must be refused. The caller reports it as ERROR_DEVICE_INTEGRITY (a code, no text). */
    fun blocks(operation: IntegrityOperation): Boolean {
        if (!enforce) return false
        return IntegrityPolicy.blocks(operation, DeviceIntegrity.check(probes), strict)
    }

    companion object {
        val ENFORCE_DEVICE_INTEGRITY = !BuildConfig.DEBUG
    }
}
