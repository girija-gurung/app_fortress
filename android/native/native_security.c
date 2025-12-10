/**
 * Native Security Layer for Android
 * 
 * This C code is much harder to reverse engineer than Java/Kotlin.
 * Compile with Android NDK and include in your app.
 * 
 * Build: Use CMakeLists.txt provided below
 */

#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <android/log.h>

#define LOG_TAG "NativeSecurity"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ============================================================================
// ANTI-DEBUGGING
// ============================================================================

/**
 * Check if process is being traced via /proc/self/status
 */
static int check_traced() {
    char buf[512];
    int traced = 0;
    
    FILE *f = fopen("/proc/self/status", "r");
    if (f == NULL) return 0;
    
    while (fgets(buf, sizeof(buf), f)) {
        if (strncmp(buf, "TracerPid:", 10) == 0) {
            int tracer_pid = atoi(buf + 10);
            if (tracer_pid != 0) {
                traced = 1;
            }
            break;
        }
    }
    
    fclose(f);
    return traced;
}

/**
 * Attempt to ptrace self - fails if already being traced
 */
static int check_ptrace() {
    // PTRACE_TRACEME will fail if we're already being traced
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        return 1; // Being traced
    }
    // Detach immediately
    ptrace(PTRACE_DETACH, 0, NULL, NULL);
    return 0;
}

/**
 * Check for common debugger processes
 */
static int check_debugger_processes() {
    const char *debuggers[] = {
        "gdb", "gdbserver", "lldb", "lldb-server",
        "android_server", "android_server64",
        "frida", "frida-server",
        NULL
    };
    
    DIR *dir = opendir("/proc");
    if (dir == NULL) return 0;
    
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type != DT_DIR) continue;
        
        char cmdline_path[256];
        snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%s/cmdline", entry->d_name);
        
        FILE *f = fopen(cmdline_path, "r");
        if (f == NULL) continue;
        
        char cmdline[256] = {0};
        fread(cmdline, 1, sizeof(cmdline) - 1, f);
        fclose(f);
        
        for (int i = 0; debuggers[i] != NULL; i++) {
            if (strstr(cmdline, debuggers[i]) != NULL) {
                closedir(dir);
                return 1;
            }
        }
    }
    
    closedir(dir);
    return 0;
}

/**
 * Main anti-debug check
 */
JNIEXPORT jboolean JNICALL
Java_com_app_security_NativeSecurity_isDebuggerAttached(JNIEnv *env, jclass clazz) {
    return check_traced() || check_ptrace() || check_debugger_processes();
}

// ============================================================================
// ROOT DETECTION
// ============================================================================

static const char *su_paths[] = {
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/system/su",
    "/system/bin/.ext/.su",
    "/system/usr/we-need-root/su-backup",
    "/system/xbin/mu",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/data/local/su",
    "/su/bin/su",
    "/magisk/.core/bin/su",
    NULL
};

static const char *root_indicators[] = {
    "/system/app/Superuser.apk",
    "/sbin/.magisk",
    "/cache/.disable_magisk",
    "/dev/.magisk.unblock",
    "/data/adb/magisk",
    "/data/adb/magisk.img",
    NULL
};

/**
 * Check for su binary
 */
static int check_su_binary() {
    for (int i = 0; su_paths[i] != NULL; i++) {
        if (access(su_paths[i], F_OK) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Check for root indicators
 */
static int check_root_indicators() {
    for (int i = 0; root_indicators[i] != NULL; i++) {
        if (access(root_indicators[i], F_OK) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Check if su command can be executed
 */
static int check_su_exec() {
    char *output = NULL;
    FILE *fp = popen("which su", "r");
    if (fp == NULL) return 0;
    
    char buf[128];
    if (fgets(buf, sizeof(buf), fp) != NULL) {
        if (strlen(buf) > 0) {
            pclose(fp);
            return 1;
        }
    }
    pclose(fp);
    return 0;
}

/**
 * Main root detection
 */
JNIEXPORT jboolean JNICALL
Java_com_app_security_NativeSecurity_isRooted(JNIEnv *env, jclass clazz) {
    return check_su_binary() || check_root_indicators() || check_su_exec();
}

// ============================================================================
// EMULATOR DETECTION
// ============================================================================

/**
 * Check for emulator files
 */
static int check_emulator_files() {
    const char *emulator_files[] = {
        "/dev/socket/qemud",
        "/dev/qemu_pipe",
        "/system/lib/libc_malloc_debug_qemu.so",
        "/sys/qemu_trace",
        "/system/bin/qemu-props",
        NULL
    };
    
    for (int i = 0; emulator_files[i] != NULL; i++) {
        if (access(emulator_files[i], F_OK) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Check system properties for emulator
 */
static int check_emulator_props() {
    char prop[256] = {0};
    
    // Check for QEMU
    __system_property_get("ro.kernel.qemu", prop);
    if (strcmp(prop, "1") == 0) return 1;
    
    // Check for goldfish
    memset(prop, 0, sizeof(prop));
    __system_property_get("ro.hardware", prop);
    if (strstr(prop, "goldfish") != NULL || 
        strstr(prop, "ranchu") != NULL ||
        strstr(prop, "vbox") != NULL) {
        return 1;
    }
    
    return 0;
}

JNIEXPORT jboolean JNICALL
Java_com_app_security_NativeSecurity_isEmulator(JNIEnv *env, jclass clazz) {
    return check_emulator_files() || check_emulator_props();
}

// ============================================================================
// HOOKING DETECTION
// ============================================================================

/**
 * Callback for dl_iterate_phdr to check loaded libraries
 */
static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data) {
    int *found = (int *)data;
    
    const char *suspicious[] = {
        "frida", "xposed", "substrate", "cydia", "saurik",
        "hook", "inject", "patch",
        NULL
    };
    
    if (info->dlpi_name != NULL) {
        for (int i = 0; suspicious[i] != NULL; i++) {
            if (strcasestr(info->dlpi_name, suspicious[i]) != NULL) {
                *found = 1;
                return 1; // Stop iteration
            }
        }
    }
    
    return 0;
}

/**
 * Check loaded libraries for hooking frameworks
 */
static int check_loaded_libraries() {
    int found = 0;
    dl_iterate_phdr(phdr_callback, &found);
    return found;
}

/**
 * Check /proc/self/maps for suspicious mappings
 */
static int check_maps() {
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == NULL) return 0;
    
    char line[512];
    const char *suspicious[] = {
        "frida", "xposed", "substrate", "cydia",
        NULL
    };
    
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; suspicious[i] != NULL; i++) {
            if (strcasestr(line, suspicious[i]) != NULL) {
                fclose(f);
                return 1;
            }
        }
    }
    
    fclose(f);
    return 0;
}

/**
 * Check for Frida port
 */
static int check_frida_port() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(27042); // Frida default port
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    
    struct timeval timeout;
    timeout.tv_sec = 0;
    timeout.tv_usec = 100000; // 100ms
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    
    int result = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    close(sock);
    
    return (result == 0) ? 1 : 0;
}

JNIEXPORT jboolean JNICALL
Java_com_app_security_NativeSecurity_isHooked(JNIEnv *env, jclass clazz) {
    return check_loaded_libraries() || check_maps() || check_frida_port();
}

// ============================================================================
// STRING ENCRYPTION (XOR-based)
// ============================================================================

/**
 * Simple XOR decryption for obfuscated strings
 * Use at runtime to decrypt sensitive strings
 */
static void xor_decrypt(char *data, int len, const char *key, int key_len) {
    for (int i = 0; i < len; i++) {
        data[i] ^= key[i % key_len];
    }
}

JNIEXPORT jstring JNICALL
Java_com_app_security_NativeSecurity_decryptString(
    JNIEnv *env, jclass clazz,
    jbyteArray encrypted, jbyteArray key
) {
    jsize enc_len = (*env)->GetArrayLength(env, encrypted);
    jsize key_len = (*env)->GetArrayLength(env, key);
    
    jbyte *enc_bytes = (*env)->GetByteArrayElements(env, encrypted, NULL);
    jbyte *key_bytes = (*env)->GetByteArrayElements(env, key, NULL);
    
    // Decrypt in place
    xor_decrypt((char *)enc_bytes, enc_len, (char *)key_bytes, key_len);
    
    // Create string from decrypted bytes
    char *decrypted = malloc(enc_len + 1);
    memcpy(decrypted, enc_bytes, enc_len);
    decrypted[enc_len] = '\0';
    
    jstring result = (*env)->NewStringUTF(env, decrypted);
    
    // Clean up
    memset(decrypted, 0, enc_len + 1);
    free(decrypted);
    
    (*env)->ReleaseByteArrayElements(env, encrypted, enc_bytes, 0);
    (*env)->ReleaseByteArrayElements(env, key, key_bytes, 0);
    
    return result;
}

// ============================================================================
// COMPREHENSIVE SECURITY CHECK
// ============================================================================

JNIEXPORT jobject JNICALL
Java_com_app_security_NativeSecurity_runSecurityCheck(JNIEnv *env, jclass clazz) {
    // Find HashMap class
    jclass hashMapClass = (*env)->FindClass(env, "java/util/HashMap");
    jmethodID hashMapInit = (*env)->GetMethodID(env, hashMapClass, "<init>", "()V");
    jmethodID hashMapPut = (*env)->GetMethodID(env, hashMapClass, "put",
        "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    
    jobject hashMap = (*env)->NewObject(env, hashMapClass, hashMapInit);
    
    // Boolean class for values
    jclass boolClass = (*env)->FindClass(env, "java/lang/Boolean");
    jmethodID boolValueOf = (*env)->GetStaticMethodID(env, boolClass, "valueOf",
        "(Z)Ljava/lang/Boolean;");
    
    // Add check results
    #define ADD_RESULT(key, value) \
        (*env)->CallObjectMethod(env, hashMap, hashMapPut, \
            (*env)->NewStringUTF(env, key), \
            (*env)->CallStaticObjectMethod(env, boolClass, boolValueOf, value))
    
    ADD_RESULT("debugger", check_traced() || check_ptrace());
    ADD_RESULT("root", check_su_binary() || check_root_indicators());
    ADD_RESULT("emulator", check_emulator_files() || check_emulator_props());
    ADD_RESULT("hooking", check_loaded_libraries() || check_maps() || check_frida_port());
    
    #undef ADD_RESULT
    
    return hashMap;
}

// ============================================================================
// JNI LOAD
// ============================================================================

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    // Early anti-debug: attempt self-trace
    ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    
    return JNI_VERSION_1_6;
}
