package com.app.fortress.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.view.accessibility.AccessibilityManager

/**
 * Finds enabled accessibility services that could be malware reading the screen
 * or tapping for the user: neither preinstalled nor installed from a trusted store.
 */
class AccessibilityServiceDetector(
    private val context: Context,
    private val isFromTrustedStore: (packageName: String) -> Boolean
) {
    /** Package names of the enabled services that are not trusted. */
    fun untrustedServices(): List<String> {
        val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            ?: return emptyList()
        return manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.applicationInfo }
            .filterNot { it.packageName == context.packageName || isPreinstalled(it) }
            .map { it.packageName }
            .distinct()
            .filterNot(isFromTrustedStore)
    }

    private fun isPreinstalled(app: ApplicationInfo): Boolean =
        app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
}
