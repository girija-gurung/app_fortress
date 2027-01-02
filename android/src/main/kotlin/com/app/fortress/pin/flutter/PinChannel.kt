package com.app.fortress.pin.flutter

import com.app.fortress.pin.PinCaptureException
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result

/**
 * Native side of the PIN module: the method channel `app_fortress/pin` and the three PIN views.
 *
 * What crosses to Dart: field names, digit counts, yes/no answers, ciphertext, the wrapped
 * View key and error codes. Never a digit, a clear PIN, a clear PIN block or the one-time
 * transport key: those stay in [com.app.fortress.pin.PinCapture] and
 * [com.app.fortress.pin.ui.SecurePinView], and are wiped there.
 */
internal class PinChannel : MethodCallHandler {

    private var channel: MethodChannel? = null

    fun attach(binding: FlutterPlugin.FlutterPluginBinding) {
        val ch = MethodChannel(binding.binaryMessenger, CHANNEL)
        ch.setMethodCallHandler(this)
        channel = ch
        binding.platformViewRegistry.registerViewFactory(VIEW_TYPE_KEYPAD, PinKeypadFactory(ch))
        binding.platformViewRegistry.registerViewFactory(VIEW_TYPE_REVEAL, PinRevealFactory())
        binding.platformViewRegistry.registerViewFactory(VIEW_TYPE_DIGITS, PinDigitsFactory(ch))
    }

    fun detach() {
        val ch = channel ?: return
        ch.setMethodCallHandler(null)
        CaptureRegistry.disposeAll(ch)
        channel = null
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        try {
            when (call.method) {
                // ------------------------------------------------------------ PIN screens
                "createCapture" -> {
                    CaptureRegistry.getOrCreate(
                        call.str("capture"),
                        call.argument<Number>("pinLength")?.toInt() ?: 4,
                        call.argument<Boolean>("strictDeviceIntegrity") ?: false,
                        checkNotNull(channel) { "Not attached to an engine" },
                    )
                    result.success(null)
                }
                "disposeCapture" -> {
                    CaptureRegistry.dispose(call.str("capture"))
                    result.success(null)
                }
                "addField" -> {
                    capture(call).addField(call.str("field"))
                    result.success(null)
                }
                "removeField" -> {
                    capture(call).removeField(call.str("field"))
                    result.success(null)
                }
                "reveal" -> {
                    capture(call).reveal(call.str("field"), call.argument<Boolean>("show") ?: false)
                    result.success(null)
                }
                "focus" -> {
                    capture(call).focus(call.str("field"))
                    result.success(null)
                }
                "clearField" -> {
                    capture(call).clear(call.str("field"))
                    result.success(null)
                }
                "clearAll" -> {
                    capture(call).clearAll()
                    result.success(null)
                }
                "isComplete" -> result.success(capture(call).isComplete(call.str("field")))
                "fieldsMatch" -> result.success(capture(call).fieldsMatch(call.str("a"), call.str("b")))

                // ------------------------------------------- encryption (ciphertext only)
                "encryptSet", "encryptReset" -> {
                    val c = capture(call)
                    val newField = call.str("newField")
                    val confirmField = call.str("confirmField")
                    val key = call.str("rsaPublicKey")
                    val e = if (call.method == "encryptSet") {
                        c.encryptSet(newField, confirmField, key)
                    } else {
                        c.encryptReset(newField, confirmField, key)
                    }
                    result.success(
                        mapOf(
                            "wrappedTransportKeyBase64" to e.wrappedTransportKeyBase64,
                            "pinBlockBase64" to e.pinBlockBase64,
                        ),
                    )
                }
                "encryptChange" -> {
                    val e = capture(call).encryptChange(
                        call.str("oldField"),
                        call.str("newField"),
                        call.str("confirmField"),
                        call.str("rsaPublicKey"),
                    )
                    result.success(
                        mapOf(
                            "wrappedTransportKeyBase64" to e.wrappedTransportKeyBase64,
                            "oldPinBlockBase64" to e.oldPinBlockBase64,
                            "newPinBlockBase64" to e.newPinBlockBase64,
                        ),
                    )
                }

                // ---------------------------------------------------------------- PIN View
                "prepareReveal" ->
                    result.success(CaptureRegistry.reveal(call.str("view")).prepareReveal(call.str("rsaPublicKey")))
                "showPin" -> {
                    CaptureRegistry.reveal(call.str("view")).showPin(call.str("pinBlock"))
                    result.success(null)
                }
                "clearReveal" -> {
                    CaptureRegistry.reveal(call.str("view")).clear()
                    result.success(null)
                }

                else -> result.notImplemented()
            }
        } catch (e: PinCaptureException) {
            result.error(e.errorCode, e.message, null)
        } catch (e: IllegalArgumentException) {
            result.error(ERROR_BAD_REQUEST, e.message, null)
        } catch (e: IllegalStateException) {
            result.error(ERROR_BAD_STATE, e.message, null)
        }
    }

    private fun capture(call: MethodCall) = CaptureRegistry.get(call.str("capture"))

    private fun MethodCall.str(name: String): String =
        argument<String>(name) ?: throw IllegalArgumentException("Missing argument: $name")

    companion object {
        const val CHANNEL = "app_fortress/pin"
        private const val ERROR_BAD_REQUEST = "SDK_BAD_REQUEST"
        private const val ERROR_BAD_STATE = "SDK_BAD_STATE"
    }
}
