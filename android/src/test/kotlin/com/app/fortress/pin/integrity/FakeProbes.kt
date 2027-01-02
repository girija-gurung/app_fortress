package com.app.fortress.pin.integrity

/** Fakes each integrity signal independently. */
internal class FakeProbes(
    var rooted: Boolean = false,
    var emulator: Boolean = false,
    var debugger: Boolean = false,
    var hooked: Boolean = false,
) : IntegrityProbes {
    var calls = 0

    override fun rooted(): Boolean = rooted.also { calls++ }
    override fun emulator(): Boolean = emulator
    override fun debugger(): Boolean = debugger
    override fun hooked(): Boolean = hooked

    companion object {
        /** One fake per signal, each with only that signal set. */
        fun eachSignal(): Map<String, FakeProbes> = mapOf(
            "rooted" to FakeProbes(rooted = true),
            "emulator" to FakeProbes(emulator = true),
            "debugger" to FakeProbes(debugger = true),
            "hooked" to FakeProbes(hooked = true),
        )

        /** An enforcing guard (as in a release build) over [probes]. */
        fun enforcing(probes: IntegrityProbes, strict: Boolean = false) =
            IntegrityGuard(strict = strict, probes = probes, enforce = true)
    }
}
