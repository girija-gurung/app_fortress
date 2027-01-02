# Changelog

## Unreleased

* Android: added the PIN module (`FortressPin`, channel `app_fortress/pin`): a native secure keypad and digits field, PIN buffers kept in native memory and wiped, ISO 9564 Format 1 PIN blocks under a one-time 3DES key wrapped with RSA-OAEP-SHA256, and a native PIN View. Dart only receives counts, yes/no answers, ciphertext and error codes. iOS answers `PIN_NOT_SUPPORTED` for now.
* SSL pinning is now enforced on every connection to a pinned host. Before, pins were only checked when a certificate had already failed normal validation, so a trusted certificate with the wrong key was accepted.
  * **Behavior change: check your pins before you update.** A wrong pin had no effect before and now blocks every connection to that host.
  * **Generate pins again** if they came from `CertificatePinGenerator.fromPemCertificate()`. It hashed only part of the key, so its pins were never valid. Pins made with the OpenSSL command stay the same.
  * **Behavior change:** a matching pin or certificate no longer replaces normal validation. For a private CA or a self-signed certificate, pass a `SecurityContext` that trusts it.
  * **Behavior change:** plain HTTP to a pinned host is rejected, connections are always direct, and `allowOnFailure` is ignored in release builds.
  * Added `blockUnpinnedHosts`, `blockPlainHttp` and `onPinMismatch`.
* iOS: Swift Package Manager support. CocoaPods continues to work.
* iOS: `isVpnActive` now detects VPN apps that use a `utun` interface (WireGuard, OpenVPN and other NetworkExtension apps); they were always skipped before.
* iOS: `isVpnActive` no longer reports the carrier tunnel used by Wi-Fi calling and VoLTE when it carries the cellular address.
* iOS: `enableScreenProtection()` now also leaves the app out of screenshots; it only reacted after one was taken before.
* iOS: `installSource` is now `sideloaded` for development, ad hoc, enterprise and simulator builds; it was `testflight` or `appstore` before, which made `isOfficialInstall` true.
* Android: added overlay protection with `AppFortress.enableOverlayProtection()` and `disableOverlayProtection()`. The plugin now declares the `HIDE_OVERLAY_WINDOWS` permission, which is granted at install.
* Android: added `AppFortress.getUntrustedAccessibilityServices()`, the `UNTRUSTED_ACCESSIBILITY_SERVICE` threat code and `SecurityConfig.blockOnUntrustedAccessibilityService`.
  * **Behavior change:** the `banking` and `enterprise` presets block on it.
* Android: screen protection is reapplied when Android recreates the activity.
* `ScreenProtectionScope` no longer turns off protection that another scope or `enableScreenProtection()` still needs. `disableScreenProtection()` returns false while a scope is mounted.
* `EncryptedString` now uses authenticated encryption. The old format let anyone who knew part of one text recover the key.
  * Text from earlier versions still decrypts. **Encrypt it again** to get the new protection.
  * A wrong key or altered text now always throws `FormatException`, and an empty key throws `ArgumentError`.
* Hooking detection finds Frida after its library and port are renamed.
* Android: root detection reports developer system builds (`userdebug` and `eng`), where `adb root` works.
  * **Behavior change:** this includes emulators without the Play Store and some custom ROMs. Set `allowRootedDevices: true` to run on them.
* Android: fixed the app freezing at its first security check on devices with permissive SELinux, such as some rooted phones.
* Native checks no longer log what they found in release builds.
* Android: `requestAttestation` now returns a real Play Integrity token (classic API with the server nonce and `cloudProjectNumber`); it returned a placeholder before.
* Added attestation that is tied to one request, so a token can't be reused for another:
  * Android: `AppFortress.requestIntegrityToken()` returns a Play Integrity standard token for a request hash. `prepareIntegrityToken()` makes the first one faster.
  * iOS: `AppFortress.createAppAttestKey()` and `signWithAppAttestKey()`. The app saves the key ID after the server accepts it, and can replace a key the server doesn't know.
* Android: Play Integrity library updated to 1.4.0.
* Android: `runSecurityCheck()`, `quickSecurityCheck()` and `SecurityGate` now check `SecurityConfig.expectedSignatures` and report `SIGNATURE_MISMATCH`. The list was ignored before; only `verifySignature()` worked.
  * **Behavior change:** an app whose certificate isn't in the list is blocked. For Google Play, list the **app signing key**, not the upload key, before you update.
* `SecurityGate` shows the reason that blocked the app. It could show a more severe threat that doesn't block. Added `SecurityStatus.highestBlockingThreat`.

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
