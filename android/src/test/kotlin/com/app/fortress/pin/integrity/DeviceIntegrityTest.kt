package com.app.fortress.pin.integrity

import android.content.Context
import android.content.pm.ApplicationInfo
import org.robolectric.RuntimeEnvironment
import com.app.fortress.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DeviceIntegrityTest {

    private val ops = IntegrityOperation.entries
    private val entryOps = listOf(IntegrityOperation.SET, IntegrityOperation.CHANGE, IntegrityOperation.RESET)

    // ---- Probes ----

    @Test
    fun eachFakedSignal_isReportedAlone() {
        assertEquals(IntegrityReport(true, false, false, false), DeviceIntegrity.check(FakeProbes(rooted = true)))
        assertEquals(IntegrityReport(false, true, false, false), DeviceIntegrity.check(FakeProbes(emulator = true)))
        assertEquals(IntegrityReport(false, false, true, false), DeviceIntegrity.check(FakeProbes(debugger = true)))
        assertEquals(IntegrityReport(false, false, false, true), DeviceIntegrity.check(FakeProbes(hooked = true)))
        assertFalse(DeviceIntegrity.check(FakeProbes()).anySignal)
    }

    @Test
    fun aProbeThatThrows_countsAsNotDetected() {
        val throwing = object : IntegrityProbes {
            override fun rooted(): Boolean = throw SecurityException()
            override fun emulator(): Boolean = throw IllegalStateException()
            override fun debugger(): Boolean = throw NoClassDefFoundError()
            override fun hooked(): Boolean = throw java.io.IOException()
        }

        assertEquals(IntegrityReport(false, false, false, false), DeviceIntegrity.check(throwing))
    }

    @Test
    fun androidProbes_runWithoutThrowing() {
        DeviceIntegrity.check(AndroidIntegrityProbes) // values depend on the host JVM
    }

    @Test
    fun debuggableHostApp_isNotADebuggerSignal() {
        val app = RuntimeEnvironment.getApplication()
        app.applicationInfo.flags = app.applicationInfo.flags or ApplicationInfo.FLAG_DEBUGGABLE

        assertFalse("no debugger attached in the test JVM", AndroidIntegrityProbes.debugger())
        assertFalse(DeviceIntegrity.check(AndroidIntegrityProbes).debugger)
    }

    // ---- Policy table ----

    @Test
    fun view_blocksOnEachSignal() {
        FakeProbes.eachSignal().forEach { (signal, probes) ->
            assertTrue("View on $signal", IntegrityPolicy.blocks(IntegrityOperation.VIEW, DeviceIntegrity.check(probes), false))
        }
    }

    @Test
    fun entry_blocksOnlyOnDebuggerOrHooked() {
        val expected = mapOf("rooted" to false, "emulator" to false, "debugger" to true, "hooked" to true)
        FakeProbes.eachSignal().forEach { (signal, probes) ->
            entryOps.forEach { op ->
                assertEquals("$op on $signal", expected[signal], IntegrityPolicy.blocks(op, DeviceIntegrity.check(probes), false))
            }
        }
    }

    @Test
    fun strict_blocksEverySignal_forEveryOperation() {
        FakeProbes.eachSignal().forEach { (signal, probes) ->
            ops.forEach { op ->
                assertTrue("strict $op on $signal", IntegrityPolicy.blocks(op, DeviceIntegrity.check(probes), true))
            }
        }
    }

    @Test
    fun cleanDevice_isNeverBlocked() {
        val clean = DeviceIntegrity.check(FakeProbes())
        ops.forEach { op ->
            assertFalse(IntegrityPolicy.blocks(op, clean, false))
            assertFalse(IntegrityPolicy.blocks(op, clean, true))
        }
    }

    // ---- Guard: enforcement switch ----

    @Test
    fun enforcingGuard_appliesThePolicy() {
        val guard = FakeProbes.enforcing(FakeProbes(rooted = true))

        assertTrue(guard.blocks(IntegrityOperation.VIEW))
        assertFalse(guard.blocks(IntegrityOperation.SET))
        assertTrue(FakeProbes.enforcing(FakeProbes(rooted = true), strict = true).blocks(IntegrityOperation.SET))
    }

    @Test
    fun debugBuild_skipsEnforcement_andDoesNotRunTheProbes() {
        assertTrue("unit tests run the debug variant", BuildConfig.DEBUG)
        assertFalse(IntegrityGuard.ENFORCE_DEVICE_INTEGRITY)
        val probes = FakeProbes(rooted = true, emulator = true, debugger = true, hooked = true)
        val guard = IntegrityGuard(strict = true, probes = probes) // default enforce

        ops.forEach { assertFalse(guard.blocks(it)) }
        assertEquals(0, probes.calls)
    }

}
