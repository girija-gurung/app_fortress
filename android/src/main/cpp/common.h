#ifndef APP_FORTRESS_COMMON_H
#define APP_FORTRESS_COMMON_H

#include <android/log.h>
#include <jni.h>

// Logging macros
#define LOG_TAG "AppFortressNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

// Common return values
#define DETECTION_TRUE 1
#define DETECTION_FALSE 0

#endif // APP_FORTRESS_COMMON_H
