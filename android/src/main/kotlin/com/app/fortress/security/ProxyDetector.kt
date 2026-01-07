package com.app.fortress.security

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

/**
 * PRODUCTION-GRADE PROXY DETECTOR
 *
 * Checks for:
 * 1. Java ProxySelector (standard)
 * 2. Android Proxy API
 * 3. LinkProperties (Android 5+)
 * 4. Global/Secure Settings
 * 5. System Properties (getprop)
 * 6. Native checks (via callback)
 */
class ProxyDetector(
    private val context: Context,
    private val nativeCheck: () -> Boolean
) {
    companion object {
        private const val TAG = "AppFortress"
    }

    fun isProxyEnabled(): Boolean {
        // 1. ProxySelector API (Most reliable for system configuration)
        if (checkProxySelectorApi()) return logAndReturn("ProxySelector API")
        
        // 2. Android Proxy API
        if (checkAndroidProxyApi()) return logAndReturn("Android Proxy API")
        
        // 3. LinkProperties (Android 5.0+)
        if (checkLinkPropertiesProxy()) return logAndReturn("LinkProperties")
        
        // 4. Global/Secure Settings
        if (checkSettingsProxy()) return logAndReturn("Settings")
        
        // 5. Java System Properties
        if (checkJavaSystemProxy()) return logAndReturn("Java System Properties")
        
        // 6. Android System Properties (getprop)
        if (checkSystemPropertiesProxy()) return logAndReturn("System Properties")
        
        // 7. Native Check
        if (nativeCheck()) return logAndReturn("Native C check")

        return false
    }

    private fun logAndReturn(method: String): Boolean {
        Log.d(TAG, "PROXY: Active proxy detected via $method")
        return true
    }

    private fun checkProxySelectorApi(): Boolean {
        return try {
            val selector = java.net.ProxySelector.getDefault() ?: return false
            val testUrls = listOf("https://www.google.com", "http://connectivitycheck.gstatic.com")
            
            for (url in testUrls) {
                val proxies = selector.select(java.net.URI(url))
                for (proxy in proxies) {
                    if (proxy.type() != java.net.Proxy.Type.DIRECT) return true
                }
            }
            false
        } catch (e: Exception) { false }
    }

    private fun checkAndroidProxyApi(): Boolean {
        return try {
            val host = android.net.Proxy.getDefaultHost()
            val port = android.net.Proxy.getDefaultPort()
            !host.isNullOrEmpty() && port > 0
        } catch (e: Exception) { false }
    }

    private fun checkLinkPropertiesProxy(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP) return false
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            cm?.activeNetwork?.let { net ->
                val props = cm.getLinkProperties(net)
                props?.httpProxy != null
            } ?: false
        } catch (e: Exception) { false }
    }

    private fun checkSettingsProxy(): Boolean {
        return try {
             val global = android.provider.Settings.Global.getString(context.contentResolver, android.provider.Settings.Global.HTTP_PROXY)
             if (!global.isNullOrEmpty() && global != ":0") return true
             
             val secure = android.provider.Settings.Secure.getString(context.contentResolver, "http_proxy")
             !secure.isNullOrEmpty() && secure != ":0"
        } catch (e: Exception) { false }
    }

    private fun checkJavaSystemProxy(): Boolean {
        return System.getProperty("http.proxyHost") != null || 
               System.getProperty("https.proxyHost") != null ||
               System.getProperty("socksProxyHost") != null
    }

    private fun checkSystemPropertiesProxy(): Boolean {
        val props = listOf(
            "net.gprs.http-proxy", "net.proxy.host", 
            "wifi.http_proxy.host"
        )
        return try {
            props.any { prop ->
                val p = Runtime.getRuntime().exec(arrayOf("getprop", prop))
                val r = BufferedReader(InputStreamReader(p.inputStream))
                val v = r.readLine()?.trim()
                !v.isNullOrEmpty() && v != "0" && v != ":0"
            }
        } catch (e: Exception) { false }
    }
    /**
     * Check if known proxy apps or MITM tools are INSTALLED.
     */
    fun isProxyOrMitmToolsInstalled(): Boolean {
        return checkProxyAppsInstalled() || checkMitmToolsInstalled()
    }

    private fun checkProxyAppsInstalled(): Boolean {
        val proxyApps = listOf(
            "org.proxydroid", "com.drony", "com.v2cross.proxy", "com.github.nicknux.ssproxy",
            "com.evozi.injector", "com.evozi.injector.lite", "com.napsternetv.napsternetv",
            "com.andyberry.tunnel", "ca.psiphon.psibot", "com.lantern.android",
            "net.openvpn.openvpn", "de.blinkt.openvpn", "com.proxifier.android",
            "com.socks.proxy", "com.socksproxy", "com.wangyihui.seproxy", "com.reqable.android",
            "com.scheler.superproxy", "com.jrzheng.supervpnfree", "hotspotshield.android.vpn",
            "org.torproject.android"
        )
        return proxyApps.any { isPackageInstalled(it) }
    }

    private fun checkMitmToolsInstalled(): Boolean {
        val mitmTools = listOf(
            "com.portswigger.burp.proxy", "portswigger.burp",
            "com.xk72.charles", "com.charlesproxy.charles",
            "com.telerik.fiddler", "com.mitmproxy.android",
            "app.greyshirts.sslcapture", "jp.co.taosoftware.android.packetcapture",
            "com.emanuelef.remote_capture", "com.minhui.networkcapture",
            "com.guoshi.httpcanary", "com.egorovandreyrm.pcapremote",
            "com.http.toolkit", "tech.httptoolkit.android.v1"
        )
        return mitmTools.any { isPackageInstalled(it) }
    }

    private fun isPackageInstalled(packageName: String): Boolean {
        return try {
            context.packageManager.getPackageInfo(packageName, 0)
            true
        } catch (e: Exception) { false }
    }
}
