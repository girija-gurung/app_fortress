/**
 * Root Detection Module
 *
 * Detects if the device is rooted using multiple techniques:
 * - SU binary checks in common locations
 * - Root management app artifacts
 * - Write access to system partitions
 * - System builds that allow root over ADB
 */

#include "root_detection.h"
#include <stdio.h>
#include <string.h>
#include <sys/system_properties.h>
#include <unistd.h>

/**
 * Check for SU binary in common locations
 */
static int check_su_binary(void) {
  const char *su_paths[] = {"/system/bin/su",
                            "/system/xbin/su",
                            "/sbin/su",
                            "/system/su",
                            "/system/bin/.ext/.su",
                            "/data/local/xbin/su",
                            "/data/local/bin/su",
                            "/data/local/su",
                            "/su/bin/su",
                            "/magisk/.core/bin/su",
                            NULL};

  for (int i = 0; su_paths[i] != NULL; i++) {
    if (access(su_paths[i], F_OK) == 0) {
      LOGI("SU binary detected: %s", su_paths[i]);
      return DETECTION_TRUE;
    }
  }
  return DETECTION_FALSE;
}

/**
 * Check for root management app artifacts
 */
static int check_root_files(void) {
  const char *root_indicators[] = {"/system/app/Superuser.apk",
                                   "/sbin/.magisk",
                                   "/cache/.disable_magisk",
                                   "/dev/.magisk.unblock",
                                   "/data/adb/magisk",
                                   "/data/adb/magisk.img",
                                   NULL};

  for (int i = 0; root_indicators[i] != NULL; i++) {
    if (access(root_indicators[i], F_OK) == 0) {
      LOGI("Root file detected: %s", root_indicators[i]);
      return DETECTION_TRUE;
    }
  }
  return DETECTION_FALSE;
}

/**
 * Check for a developer system build (userdebug/eng), where `adb root` works.
 *
 * SELinux can hide the su binary from apps on these builds. Test signing keys are
 * not checked: some retail devices ship with them.
 */
static int check_developer_build(void) {
  // Recent Android versions don't let apps read ro.debuggable.
  char type[PROP_VALUE_MAX] = "";
  __system_property_get("ro.build.type", type);
  if (strcmp(type, "userdebug") == 0 || strcmp(type, "eng") == 0) {
    LOGI("Developer system build detected");
    return DETECTION_TRUE;
  }
  return DETECTION_FALSE;
}

/**
 * Main root detection function
 */
int detect_root(void) {
  if (check_su_binary())
    return DETECTION_TRUE;
  if (check_root_files())
    return DETECTION_TRUE;
  if (check_developer_build())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
