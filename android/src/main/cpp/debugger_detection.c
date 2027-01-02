/**
 * Debugger Detection Module
 *
 * Detects if a debugger is attached or hooking framework is present:
 * - TracerPid check in /proc/self/status
 * - ptrace(PTRACE_TRACEME) check
 * - Frida/Xposed/Substrate artifacts in memory maps
 * - Frida server port connection
 * - Frida's code and threads, which survive renaming its library or port
 */

#include "debugger_detection.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <link.h>
#include <netinet/in.h>
#include <stddef.h>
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
 * A string that Frida's own code needs. Built at runtime, so that this library
 * doesn't contain it.
 */
static void frida_marker(char out[10]) {
  snprintf(out, 10, "%s:%s", "frida", "rpc");
}

static int is_system_library(const char *path) {
  const char *prefixes[] = {"/system", "/apex/", "/vendor/", "/product/",
                            "/odm/",   "[",      NULL};
  for (int i = 0; prefixes[i] != NULL; i++) {
    if (strncmp(path, prefixes[i], strlen(prefixes[i])) == 0)
      return 1;
  }
  return strncmp(path, "linux-vdso", 10) == 0 || strncmp(path, "linux-gate", 10) == 0;
}

static int marker_callback(struct dl_phdr_info *info, size_t size, void *data) {
  if (info->dlpi_name == NULL || is_system_library(info->dlpi_name))
    return 0;

  char marker[10];
  frida_marker(marker);
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *segment = &info->dlpi_phdr[i];
    if (segment->p_type != PT_LOAD || !(segment->p_flags & PF_R) ||
        (segment->p_flags & PF_W))
      continue;
    if (memmem((const void *)(info->dlpi_addr + segment->p_vaddr),
               segment->p_filesz, marker, strlen(marker)) != NULL) {
      LOGI("Frida code detected in: %s", info->dlpi_name);
      *(int *)data = DETECTION_TRUE;
      return 1;
    }
  }
  return 0;
}

static int count_callback(struct dl_phdr_info *info, size_t size, void *data) {
  // Android 10 and older don't fill in dlpi_adds.
  if (size >= offsetof(struct dl_phdr_info, dlpi_adds) + sizeof(info->dlpi_adds))
    *(unsigned long long *)data = info->dlpi_adds;
  return 1;
}

/**
 * Check the app's own libraries for Frida's code. Skipped if nothing was loaded
 * since the last clean scan, which only Android 11 and newer can tell.
 */
static int check_frida_code(void) {
  static _Atomic unsigned long long clean_at = 0;
  unsigned long long loads = 0;
  dl_iterate_phdr(count_callback, &loads);
  if (loads != 0 && loads == clean_at)
    return DETECTION_FALSE;

  int found = DETECTION_FALSE;
  dl_iterate_phdr(marker_callback, &found);
  if (!found)
    clean_at = loads;
  return found;
}

/**
 * Check for the thread that runs Frida scripts
 */
static int check_frida_threads(void) {
  DIR *tasks = opendir("/proc/self/task");
  if (tasks == NULL)
    return DETECTION_FALSE;

  int found = DETECTION_FALSE;
  struct dirent *entry;
  while (!found && (entry = readdir(tasks)) != NULL) {
    char path[300];
    snprintf(path, sizeof(path), "/proc/self/task/%s/comm", entry->d_name);
    FILE *f = fopen(path, "r");
    if (f == NULL)
      continue;
    char name[32] = "";
    if (fgets(name, sizeof(name), f) != NULL &&
        (strncmp(name, "gum-js-loop", 11) == 0 ||
         strncmp(name, "frida", 5) == 0)) {
      LOGI("Frida thread detected: %s", name);
      found = DETECTION_TRUE;
    }
    fclose(f);
  }
  closedir(tasks);
  return found;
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
  if (check_frida_threads())
    return DETECTION_TRUE;
  if (check_frida_code())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
