package com.app.fortress.pin.flutter

import com.app.fortress.pin.PinCapture
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StandardMethodCodec
import java.nio.ByteBuffer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** An app can run several Flutter engines, each with its own [PinChannel]. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class CaptureRegistryTest {

    private val ui = Engine()
    private val background = Engine()

    @After
    fun tearDown() {
        CaptureRegistry.disposeAll(ui.channel)
        CaptureRegistry.disposeAll(background.channel)
    }

    @Test
    fun events_goToTheEngineThatOwnsThePinScreen() {
        val onScreen = create("a", ui)
        create("b", background)

        onScreen.addField("new")

        assertEquals(listOf("onFieldChanged"), ui.events)
        assertEquals(emptyList<String>(), background.events)
    }

    @Test
    fun engineGoesAway_otherPinScreensKeepWorking() {
        val onScreen = create("a", ui)
        create("b", background)

        CaptureRegistry.disposeAll(background.channel)
        onScreen.addField("new")

        assertEquals(listOf("onFieldChanged"), ui.events)
        assertThrows(IllegalArgumentException::class.java) { CaptureRegistry.get("b") }
    }

    @Test
    fun engineGoesAway_itsPinIsWipedWithoutEvents() {
        val capture = create("a", ui)
        capture.addField("new")
        capture.focus("new")
        capture.onKey(1)
        assertEquals(1, capture.length("new"))
        ui.events.clear()

        CaptureRegistry.disposeAll(ui.channel)

        assertEquals(0, capture.length("new"))
        assertEquals(emptyList<String>(), ui.events)
    }

    private fun create(id: String, engine: Engine): PinCapture =
        CaptureRegistry.getOrCreate(id, 4, false, engine.channel)

    /** Records the names of the events sent to one engine. */
    private class Engine : BinaryMessenger {
        val events = mutableListOf<String>()
        val channel = MethodChannel(this, PinChannel.CHANNEL)

        override fun send(channel: String, message: ByteBuffer?) = send(channel, message, null)

        override fun send(
            channel: String,
            message: ByteBuffer?,
            callback: BinaryMessenger.BinaryReply?,
        ) {
            message!!.rewind()
            events += StandardMethodCodec.INSTANCE.decodeMethodCall(message).method
        }

        override fun setMessageHandler(
            channel: String,
            handler: BinaryMessenger.BinaryMessageHandler?,
        ) = Unit
    }
}
