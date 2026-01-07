/**
 * Emulator Detection Module
 *
 * Detects if the app is running on an emulator using multiple techniques:
 * - File system checks (QEMU, Goldfish, VirtualBox files)
 * - CPU architecture analysis (x86 vs ARM)
 * - System property checks (ro.kernel.qemu)
 */

#include "emulator_detection.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/**
 * Check for emulator-specific files
 * This is harder to bypass than Java checks
 */
static int check_emulator_files(void) {
  const char *emulator_files[] = {
      // === QEMU/Goldfish (Android SDK Emulator) ===
      "/dev/socket/qemud", "/dev/qemu_pipe", "/dev/goldfish_pipe",
      "/system/lib/libc_malloc_debug_qemu.so", "/sys/qemu_trace",
      "/system/bin/qemu-props", "/dev/qemu_trace",

      // === Genymotion ===
      "/dev/socket/genyd", "/dev/socket/baseband_genyd",
      "/system/bin/genymotion-vbox-sf",

      // === BlueStacks ===
      "/mnt/windows/BstSharedFolder", "/data/data/com.bluestacks.appmart",
      "/data/bluestacks.prop",

      // === NoxPlayer ===
      "/system/bin/nox-prop", "/data/property/persist.nox.modem.path",
      "/fstab.nox",

      // === MEmu ===
      "/system/bin/memu-prop", "/fstab.memu",

      // === LDPlayer ===
      "/system/bin/ld-prop",

      // === Generic Emulator Indicators ===
      "/system/bin/microvirt-prop", "/sys/devices/virtual/misc/goldfish_pipe",
      "/sys/bus/platform/drivers/goldfish_pipe",

      NULL};

  for (int i = 0; emulator_files[i] != NULL; i++) {
    if (access(emulator_files[i], F_OK) == 0) {
      LOGI("Emulator file detected: %s", emulator_files[i]);
      return DETECTION_TRUE;
    }
  }
  return DETECTION_FALSE;
}

/**
 * Check CPU info for x86 architecture
 * Real Android devices are ARM-based
 * Emulators typically use x86/x86_64
 */
static int check_cpu_info(void) {
  FILE *f = fopen("/proc/cpuinfo", "r");
  if (f == NULL) {
    return DETECTION_FALSE;
  }

  char line[256];
  int is_x86 = DETECTION_FALSE;

  while (fgets(line, sizeof(line), f)) {
    // Convert to lowercase for comparison
    for (int i = 0; line[i]; i++) {
      line[i] = tolower(line[i]);
    }

    // Check for x86/x86_64 indicators
    if (strstr(line, "intel") != NULL || strstr(line, "amd") != NULL ||
        strstr(line, "x86") != NULL || strstr(line, "i686") != NULL ||
        strstr(line, "i386") != NULL) {
      is_x86 = DETECTION_TRUE;
      LOGI("x86 CPU detected in /proc/cpuinfo");
      break;
    }
  }

  fclose(f);
  return is_x86;
}

/**
 * Check system properties for emulator indicators
 */
static int check_system_properties(void) {
  // Check for QEMU kernel property
  FILE *f = popen("getprop ro.kernel.qemu 2>/dev/null", "r");
  if (f != NULL) {
    char value[32];
    if (fgets(value, sizeof(value), f) != NULL) {
      if (value[0] == '1') {
        LOGI("QEMU kernel property detected");
        pclose(f);
        return DETECTION_TRUE;
      }
    }
    pclose(f);
  }

  return DETECTION_FALSE;
}

/**
 * Main emulator detection function
 * Combines multiple detection methods
 */
int detect_emulator(void) {
  // Multiple checks for comprehensive detection
  if (check_emulator_files())
    return DETECTION_TRUE;
  if (check_cpu_info())
    return DETECTION_TRUE;
  if (check_system_properties())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
