#ifndef APP_FORTRESS_COMMON_H
#define APP_FORTRESS_COMMON_H

#include <android/log.h>
#include <jni.h>

// Logging macros. Silent in release builds, so logcat doesn't tell an attacker
// which check fired. The call stays in an unreachable branch to keep its
// arguments "used" under -Werror.
#define LOG_TAG "AppFortressNative"
#ifdef NDEBUG
#define LOG_ENABLED 0
#else
#define LOG_ENABLED 1
#endif
#define LOG(priority, ...) \
    do { if (LOG_ENABLED) __android_log_print(priority, LOG_TAG, __VA_ARGS__); } while (0)
#define LOGI(...) LOG(ANDROID_LOG_INFO, __VA_ARGS__)
#define LOGE(...) LOG(ANDROID_LOG_ERROR, __VA_ARGS__)
#define LOGD(...) LOG(ANDROID_LOG_DEBUG, __VA_ARGS__)

// Common return values
#define DETECTION_TRUE 1
#define DETECTION_FALSE 0

#endif // APP_FORTRESS_COMMON_H
