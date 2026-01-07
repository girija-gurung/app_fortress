package com.app.fortress.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.net.NetworkInterface

/**
 * PRODUCTION-GRADE VPN DETECTOR
 */
class VpnDetector(
    private val context: Context,
    private val nativeCheck: () -> Boolean
) {
    companion object {
        private const val TAG = "AppFortress"
    }

    fun isVpnActive(): Boolean {
        // Native check (Harder to bypass)
        if (nativeCheck()) {
            Log.d(TAG, "VPN: Active VPN detected via Native C check")
            return true
        }

        // Java Layer Checks
        return checkVpnNetworkCapabilities() ||
               checkVpnInterfaces() ||
               checkVpnRouteTable() ||
               checkVpnLegacy()
    }

    private fun checkVpnNetworkCapabilities(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return false
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active)
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        } catch (e: Exception) { false }
    }

    private fun checkVpnInterfaces(): Boolean {
        return try {
            val vpnPrefixes = listOf("tun", "tap", "ppp", "ipsec", "utun")
            val interfaces = NetworkInterface.getNetworkInterfaces()
            
            interfaces?.toList()?.any { iface ->
                val name = iface.name.lowercase()
                val isUp = iface.isUp
                val hasAddr = iface.inetAddresses.hasMoreElements()
                
                isUp && hasAddr && vpnPrefixes.any { name.startsWith(it) }
            } ?: false
        } catch (e: Exception) { false }
    }

    private fun checkVpnRouteTable(): Boolean {
        return try {
            val file = File("/proc/net/route")
            if (!file.exists()) return false
            
            val vpnPrefixes = listOf("tun", "tap", "ppp", "ipsec")
            BufferedReader(FileReader(file)).use { reader ->
                reader.lineSequence().any { line ->
                    val parts = line.split("\\s+".toRegex())
                    if (parts.isNotEmpty()) {
                        val iface = parts[0].lowercase()
                        vpnPrefixes.any { iface.startsWith(it) }
                    } else false
                }
            }
        } catch (e: Exception) { false }
    }

    private fun checkVpnLegacy(): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            @Suppress("DEPRECATION")
            val info = cm?.getNetworkInfo(ConnectivityManager.TYPE_VPN)
            info?.isConnectedOrConnecting == true
        } catch (e: Exception) { false }
    }
}
