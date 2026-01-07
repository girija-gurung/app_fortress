/**
 * Debugger Detection Module
 *
 * Detects if a debugger is attached or hooking framework is present:
 * - TracerPid check in /proc/self/status
 * - ptrace(PTRACE_TRACEME) check
 * - Frida/Xposed/Substrate artifacts in memory maps
 * - Frida server port connection
 */

#include "debugger_detection.h"
#include <arpa/inet.h>
#include <link.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <unistd.h>

/**
 * Check TracerPid in /proc/self/status
 * If it's not 0, something is tracing the process
 */
static int check_traced(void) {
  char buf[512];
  int traced = DETECTION_FALSE;

  FILE *f = fopen("/proc/self/status", "r");
  if (f == NULL)
    return DETECTION_FALSE;

  while (fgets(buf, sizeof(buf), f)) {
    if (strncmp(buf, "TracerPid:", 10) == 0) {
      int tracer_pid = atoi(buf + 10);
      if (tracer_pid != 0) {
        LOGI("Debugger detected via TracerPid: %d", tracer_pid);
        traced = DETECTION_TRUE;
      }
      break;
    }
  }

  fclose(f);
  return traced;
}

/**
 * Callback for dl_iterate_phdr to checks loaded libraries for hooking
 * frameworks
 */
static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data) {
  int *found = (int *)data;

  const char *suspicious[] = {"frida", "xposed", "substrate", "cydia",
                              "hook",  "inject", NULL};

  if (info->dlpi_name != NULL) {
    for (int i = 0; suspicious[i] != NULL; i++) {
      if (strcasestr(info->dlpi_name, suspicious[i]) != NULL) {
        LOGI("Hooking framework detected in loaded libs: %s", info->dlpi_name);
        *found = DETECTION_TRUE;
        return 1; // Stop iteration
      }
    }
  }

  return 0;
}

static int check_loaded_libraries(void) {
  int found = DETECTION_FALSE;
  dl_iterate_phdr(phdr_callback, &found);
  return found;
}

/**
 * Check for default Frida server port (27042)
 */
static int check_frida_port(void) {
  int sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock < 0)
    return DETECTION_FALSE;

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(27042);
  addr.sin_addr.s_addr = inet_addr("127.0.0.1");

  struct timeval timeout;
  timeout.tv_sec = 0;
  timeout.tv_usec = 100000; // 100ms
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

  int result = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
  close(sock);

  if (result == 0) {
    LOGI("Frida server port 27042 is open");
    return DETECTION_TRUE;
  }
  return DETECTION_FALSE;
}

/**
 * Check memory maps for suspicious libraries
 */
static int check_maps_for_hooks(void) {
  FILE *f = fopen("/proc/self/maps", "r");
  if (f == NULL)
    return DETECTION_FALSE;

  char line[512];
  const char *suspicious[] = {"frida", "xposed", "substrate", NULL};

  while (fgets(line, sizeof(line), f)) {
    for (int i = 0; suspicious[i] != NULL; i++) {
      if (strcasestr(line, suspicious[i]) != NULL) {
        LOGI("Hooking framework detected in maps: %s", suspicious[i]);
        fclose(f);
        return DETECTION_TRUE;
      }
    }
  }

  fclose(f);
  return DETECTION_FALSE;
}

/**
 * Checks specifically for active debuggers (TracerPid)
 * Note: checks for PTRACE_TRACEME are excluded here to avoid false positives
 * with strict SELinux policies on some devices.
 */
int detect_active_debugger(void) {
  if (check_traced())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}

/**
 * Checks specifically for hooking frameworks (Frida, Xposed)
 */
int detect_hooking_framework(void) {
  if (check_loaded_libraries())
    return DETECTION_TRUE;
  if (check_frida_port())
    return DETECTION_TRUE;
  if (check_maps_for_hooks())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
