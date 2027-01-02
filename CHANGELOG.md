# Changelog

## 2.0.0

### Before you update

Some settings that had no effect before are now enforced, and can block your app or its connections.

* **Flutter 3.44 and Dart 3.12 or later are required.**
* **SSL pins:** a wrong pin now blocks every connection to that host. Check your pins before you release.
  * Generate pins again if they came from `CertificatePinGenerator.fromPemCertificate()`. It hashed only part of the key, so its pins were never valid. Pins made with the OpenSSL command stay the same.
  * A matching pin or certificate no longer replaces normal validation. For a private CA or a self-signed certificate, pass a `SecurityContext` that trusts it.
  * Plain HTTP to a pinned host is rejected, connections are always direct, and `allowOnFailure` is ignored in release builds.
* **Android signatures:** an app whose certificate isn't in `SecurityConfig.expectedSignatures` is now blocked. For Google Play, list the **app signing key**, not the upload key.
* **Presets:** `banking` and `enterprise` now block untrusted accessibility services.
* **Android root detection** now reports developer system builds (`userdebug` and `eng`), where `adb root` works. This includes emulators without the Play Store and some custom ROMs. Set `allowRootedDevices: true` to run on them.
* **`EncryptedString`:** text from earlier versions still decrypts. Encrypt it again to get the new protection. A wrong key or altered text now always throws `FormatException`, and an empty key throws `ArgumentError`.
* **iOS `installSource`** is now `sideloaded` for development, ad hoc, enterprise and simulator builds, so `isOfficialInstall` is false for them.

### Added

* Attestation that is tied to one request, so a token can't be reused for another:
  * Android: `AppFortress.requestIntegrityToken()` returns a Play Integrity standard token for a request hash. `prepareIntegrityToken()` makes the first one faster.
  * iOS: `AppFortress.createAppAttestKey()` and `signWithAppAttestKey()`. The app saves the key ID after the server accepts it, and can replace a key the server doesn't know.
* SSL pinning: `blockUnpinnedHosts`, `blockPlainHttp` and `onPinMismatch`.
* iOS: Swift Package Manager support. CocoaPods continues to work.
* Android: overlay protection with `AppFortress.enableOverlayProtection()` and `disableOverlayProtection()`. The plugin now declares the `HIDE_OVERLAY_WINDOWS` permission, which is granted at install.
* Android: `AppFortress.getUntrustedAccessibilityServices()`, the `UNTRUSTED_ACCESSIBILITY_SERVICE` threat code and `SecurityConfig.blockOnUntrustedAccessibilityService`.
* Android: the PIN module (`FortressPin`), for apps that send PINs to a server whose HSM opens them. It has a native keypad, digits field and PIN View. PINs stay in native memory and are wiped after use; Dart only receives counts, yes/no answers, ciphertext and error codes. PIN blocks are ISO 9564 Format 1 under a one-time 3DES key, wrapped with RSA-OAEP-SHA256. iOS answers `PIN_NOT_SUPPORTED` for now.
* `SecurityStatus.highestBlockingThreat`.

### Changed

* `EncryptedString` uses authenticated encryption. The old format let anyone who knew part of one text recover the key.
* Hooking detection finds Frida after its library and port are renamed.
* iOS: `enableScreenProtection()` also leaves the app out of screenshots; it only reacted after one was taken before.
* Native checks no longer log what they found in release builds.
* Android: Play Integrity library updated to 1.4.0, and the plugin uses Flutter's built-in Kotlin.

### Fixed

* SSL pinning is enforced on every connection to a pinned host. Before, pins were only checked when a certificate had already failed normal validation, so a trusted certificate with the wrong key was accepted.
* Android: `requestAttestation()` returns a real Play Integrity token (classic API with the server nonce and `cloudProjectNumber`); it returned a placeholder before.
* Android: `runSecurityCheck()`, `quickSecurityCheck()` and `SecurityGate` check `expectedSignatures` and report `SIGNATURE_MISMATCH`. Only `verifySignature()` used the list before.
* Android: release builds no longer fail because of a missing `consumer-rules.pro`.
* Android: the app no longer freezes at its first security check on devices with permissive SELinux, such as some rooted phones.
* Android: screen protection is reapplied when Android recreates the activity.
* iOS: `isVpnActive` detects VPN apps that use a `utun` interface (WireGuard, OpenVPN and other NetworkExtension apps); they were always skipped before.
* iOS: `isVpnActive` no longer reports the carrier tunnel used by Wi-Fi calling and VoLTE when it carries the cellular address.
* `ScreenProtectionScope` no longer turns off protection that another scope or `enableScreenProtection()` still needs. `disableScreenProtection()` returns false while a scope is mounted.
* `SecurityGate` shows the reason that blocked the app. It could show a more severe threat that doesn't block.

## 1.0.4

* Added screenshot and screen-recording protection APIs:
  * `AppFortress.enableScreenProtection()`
  * `AppFortress.disableScreenProtection()`
  * `ScreenProtectionScope` widget for page-level protection.
* Added Android developer-mode signals:
  * `isDeveloperOptionsEnabled`
  * `isAdbEnabled`
  * New threat codes: `DEVELOPER_OPTIONS_ENABLED`, `ADB_ENABLED`.
* Added configurable blocking controls:
  * `blockOnDeveloperOptions`
  * `blockOnAdb`.
* Added policy presets for easier production hardening:
  * `SecurityConfig.banking(...)`
  * `SecurityConfig.consumer(...)`
  * `SecurityConfig.enterprise(...)`.
* Improved Android emulator/debugger reliability and reduced real-device false positives.
* Improved iOS VPN detection behavior to reduce false positives on real devices.
* Normalized cross-platform threat code handling and improved full-check consistency.
* Updated iOS signature behavior:
  * `verifySignature` now returns explicit `UNSUPPORTED` when expected signatures are provided, enforcing App Attest + server-side verification flow.
* Extended SSL pinning capabilities:
  * Added `PinnedHttpOverrides` for global `HttpOverrides` integration.
  * Added `CertificatePinConfig.fromAssetCertificates(...)` convenience helper.
  * Added compatibility fallbacks (SPKI primary, cert-hash fallback, legacy cert-bytes fallback).
* Updated README and example app for new APIs and improved status UX.

## 1.0.3
* Android package issue

## 1.0.2 - 2026-01-18

* Improved emulator detection to correctly support third-party emulators (e.g., BlueStacks).
* SSL certificate pinning fixed to use RFC 7469–compliant SPKI public key hashing (existing pins must be regenerated).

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
