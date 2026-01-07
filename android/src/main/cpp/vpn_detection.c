/**
 * VPN Detection Module
 *
 * Detects if a VPN is active by checking network interfaces and routing table.
 * Uses robust file system checks compatible with all Android versions.
 */

#include "vpn_detection.h"
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/**
 * Check network interfaces for VPN indicators (tun, tap, ppp)
 * Iterates /sys/class/net to be compatible with all Android versions (API 21+)
 * This avoids dependency on getifaddrs which is only available in API 24+
 */
static int check_vpn_interfaces(void) {
  DIR *dir;
  struct dirent *entry;
  int detected = DETECTION_FALSE;
  const char *vpn_prefixes[] = {"tun", "tap", "ppp", "ipsec", "utun", NULL};

  dir = opendir("/sys/class/net");
  if (dir == NULL) {
    return DETECTION_FALSE;
  }

  while ((entry = readdir(dir)) != NULL) {
    // Skip . and ..
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
      continue;
    }

    // Skip loopback
    if (strcmp(entry->d_name, "lo") == 0)
      continue;

    for (int i = 0; vpn_prefixes[i] != NULL; i++) {
      if (strncmp(entry->d_name, vpn_prefixes[i], strlen(vpn_prefixes[i])) ==
          0) {
        // Check if interface is actually up
        char state_path[256];
        snprintf(state_path, sizeof(state_path), "/sys/class/net/%s/operstate",
                 entry->d_name);

        FILE *f = fopen(state_path, "r");
        if (f != NULL) {
          char state[64];
          if (fgets(state, sizeof(state), f) != NULL) {
            // Check if state is "up" or "unknown" (common for tunnels)
            if (strstr(state, "up") != NULL ||
                strstr(state, "unknown") != NULL) {
              LOGI("VPN interface detected and UP: %s", entry->d_name);
              detected = DETECTION_TRUE;
            }
          }
          fclose(f);
        }

        if (detected)
          break;
      }
    }
    if (detected)
      break;
  }

  closedir(dir);
  return detected;
}

/**
 * Check routing table for VPN interfaces
 * Reads /proc/net/route directly
 */
static int check_vpn_routes(void) {
  FILE *f = fopen("/proc/net/route", "r");
  if (f == NULL)
    return DETECTION_FALSE;

  char line[512];
  int detected = DETECTION_FALSE;
  const char *vpn_prefixes[] = {"tun", "tap", "ppp", "ipsec", NULL};

  // Skip header line
  fgets(line, sizeof(line), f);

  while (fgets(line, sizeof(line), f)) {
    char iface[32];
    if (sscanf(line, "%31s", iface) == 1) {
      for (int i = 0; vpn_prefixes[i] != NULL; i++) {
        if (strncmp(iface, vpn_prefixes[i], strlen(vpn_prefixes[i])) == 0) {
          LOGI("VPN route detected on interface: %s", iface);
          detected = DETECTION_TRUE;
          break;
        }
      }
    }
    if (detected)
      break;
  }

  fclose(f);
  return detected;
}

/**
 * Main VPN detection function
 */
int detect_vpn(void) {
  if (check_vpn_interfaces())
    return DETECTION_TRUE;
  if (check_vpn_routes())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
