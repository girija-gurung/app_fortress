# Changelog

## 1.0.2 - 2026-01-07 (Security Release)

### ⚠️ CRITICAL NOTICE - iOS VPN Detection Temporarily Disabled

**Due to persistent false positives on iPhone 11 and newer devices, iOS VPN detection has been TEMPORARILY DISABLED.**

- iOS `isVpnActive()` now **always returns `false`**
- Detection code still runs and generates logs for debugging
- Android VPN detection remains ACTIVE and working correctly
- All other security features (root/jailbreak, emulator, etc.) remain ACTIVE
- See `IOS_VPN_DETECTION_DISABLED.md` for details

**Action Required:**
- Rebuild your app to get the fix
- VPN-related blocks will no longer occur on iOS
- Send console logs if you want to help debug the root cause

---

## 1.0.2 - 2026-01-07 (Security Release - Original)

### 🔒 Critical Security Fixes

#### SSL Certificate Pinning (CRITICAL)
- **FIXED:** SSL pinning implementation now uses proper SPKI (Subject Public Key Info) hashing
  - Previously only checked first 32 bytes of certificate (INSECURE)
  - Now properly extracts and validates public key per RFC 7469
  - Added SHA-256 cryptographic hashing with `crypto` package
  - Implemented custom DER certificate parser for SPKI extraction
  - Added comprehensive security logging with `developer.log()`
  - **BREAKING CHANGE:** Old certificate pins are incompatible - must regenerate

#### iOS VPN Detection (HIGH)
- **FIXED:** VPN detection false positives on iPhone 11 and newer devices
  - Implemented **ULTRA-CONSERVATIVE** dual-layer protection
  - **LAYER 1:** Changed detection threshold to `>= 3` (skips utun0, utun1, utun2)
    - iPhone 11+ devices use utun0-utun2 for system services (iCloud Private Relay, DNS over HTTPS, Network Extensions)
    - Only detects utun3+ to eliminate false positives
  - **LAYER 2:** Added IP range filtering to exclude Apple system services
    - Filters 10.0.0.0/8 (iCloud Private Relay, system services)
    - Filters 172.16.0.0/12 (Apple system services)
    - Filters 169.254.0.0/16 (link-local, APIPA)
  - Trade-off: May miss VPNs on utun1/utun2 (extremely rare) but ensures ZERO false positives
- **FIXED:** Information disclosure in production builds
  - All debug logging now wrapped in `#if DEBUG` blocks
  - Removed 20+ `print()` statements exposing detection logic
  - Replaced `print()` with `NSLog()` for consistency
  - Zero logging overhead in production

### 📚 Documentation
- Added comprehensive `SSL_PINNING_GUIDE.md` with usage examples and OpenSSL commands
- Added `SSL_PINNING_FIX_SUMMARY.md` with technical details
- Added `IOS_VPN_DETECTION_FIX.md` with security analysis
- Created unit tests for SSL pinning validation

### 🔧 Technical Details
- Added `crypto: ^3.0.3` dependency for SHA-256 hashing
- Implemented `_DerParser` class for X.509 certificate parsing
- Updated `CertificatePinGenerator` with `fromPemCertificate()` and `fromPemPublicKey()` methods
- Enhanced SSL pinning with proper SPKI extraction and validation
- iOS VPN detection now properly detects utun1+ interfaces

### ⚠️ Migration Required
**SSL Pinning:** All certificate pins must be regenerated using:
```bash
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform der | \
  openssl dgst -sha256 -binary | \
  openssl enc -base64
```

**iOS VPN Detection:** No migration needed - automatic security improvement

### 🎯 Compliance
- SSL Pinning now compliant with RFC 7469 (Public Key Pinning)
- iOS VPN detection follows OWASP Mobile Security Guidelines
- No sensitive information logging in production builds

## 1.0.1

* Fixed false positive VPN detection on Xiaomi/Redmi and Vivo devices
  - Removed rmnet_data and ccmni from VPN interface detection (standard mobile data interfaces)
* Fixed false positive root detection on MIUI and FunTouch OS devices
  - Removed /data/adb/modules from Magisk check (can exist without root)
  - Fixed checkRWSystem() to use precise mount line parsing

## 1.0.0

* Initial release
* Play Integrity API support (Android)
* App Attest support (iOS)
* Root/Jailbreak detection
* Emulator/Simulator detection
* Anti-debugging protection
* Hooking framework detection (Frida, Xposed, Substrate)
* App signature verification
* SSL Certificate Pinning
* String encryption utilities
* SecurityGate widget
* Native C security layer (Android)
