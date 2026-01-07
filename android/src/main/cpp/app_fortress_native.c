/**
 * Native Security Layer for App Fortress
 *
 * Main entry point for JNI calls.
 * Delegates actual checks to modular detection files.
 */

#include "common.h"
#include "debugger_detection.h"
#include "emulator_detection.h"
#include "proxy_detection.h"
#include "root_detection.h"
#include "vpn_detection.h"
#include <sys/ptrace.h>

// ============================================================================
// JNI INITIALIZATION
// ============================================================================

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
  // Early anti-debug: attempt self-trace
  ptrace(PTRACE_TRACEME, 0, NULL, NULL);
  return JNI_VERSION_1_6;
}

// ============================================================================
// JNI EXPORTS
// ============================================================================

JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsRooted(JNIEnv *env,
                                                       jobject thiz) {
  return detect_root() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsEmulator(JNIEnv *env,
                                                         jobject thiz) {
  return detect_emulator() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsDebuggerAttached(JNIEnv *env,
                                                                 jobject thiz) {
  return detect_active_debugger() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsHooked(JNIEnv *env,
                                                       jobject thiz) {
  return detect_hooking_framework() ? JNI_TRUE : JNI_FALSE;
}

// New Native Methods for Proxy and VPN
JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsProxyEnabled(JNIEnv *env,
                                                             jobject thiz) {
  return detect_proxy() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_app_fortress_AppFortressPlugin_nativeIsVpnActive(JNIEnv *env,
                                                          jobject thiz) {
  return detect_vpn() ? JNI_TRUE : JNI_FALSE;
}
