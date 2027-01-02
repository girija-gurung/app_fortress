package com.app.fortress.pin.ui

import android.app.Activity
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import com.app.fortress.AppFortressPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The PIN views and the plugin's screen protection share one window flag. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SecureWindowFlagTest {

    private val window = Robolectric.buildActivity(Activity::class.java).setup().get().window
    private val plugin = AppFortressPlugin()

    @Before
    fun attachPlugin() {
        val binding = Proxy.newProxyInstance(
            javaClass.classLoader,
            arrayOf(ActivityPluginBinding::class.java),
        ) { _, method, _ -> if (method.name == "getActivity") window.context else null }
        plugin.onAttachedToActivity(binding as ActivityPluginBinding)
    }

    @Test
    fun pinView_protectsTheWindowOnlyWhileShown() {
        SecureWindowFlag.acquire(window)
        assertTrue(isSecure())

        SecureWindowFlag.release(window)
        assertFalse(isSecure())
    }

    @Test
    fun appDisablesProtection_pinViewStaysProtected() {
        assertEquals(true, call("enableScreenProtection"))
        SecureWindowFlag.acquire(window)

        assertEquals(false, call("disableScreenProtection"))
        assertTrue("the PIN view must stay protected", isSecure())

        SecureWindowFlag.release(window)
        assertFalse("the app turned its protection off", isSecure())
    }

    @Test
    fun appEnablesProtection_survivesThePinView() {
        SecureWindowFlag.acquire(window)
        assertEquals(true, call("enableScreenProtection"))

        SecureWindowFlag.release(window)
        assertTrue("the app's protection must stay on", isSecure())

        assertEquals(true, call("disableScreenProtection"))
        assertFalse(isSecure())
    }

    @Test
    fun twoPinViews_protectedUntilTheLastOneCloses() {
        SecureWindowFlag.acquire(window)
        SecureWindowFlag.acquire(window)

        SecureWindowFlag.release(window)
        assertTrue(isSecure())

        SecureWindowFlag.release(window)
        assertFalse(isSecure())
    }

    private fun isSecure() = window.attributes.flags and FLAG_SECURE != 0

    private fun call(method: String): Any? {
        var answer: Any? = null
        plugin.onMethodCall(
            MethodCall(method, null),
            object : MethodChannel.Result {
                override fun success(result: Any?) {
                    answer = result
                }

                override fun error(code: String, message: String?, details: Any?) = error(code)
                override fun notImplemented() = error("$method is not implemented")
            },
        )
        return answer
    }
}
