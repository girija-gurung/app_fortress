# Code review guidance

- Prioritize correctness, security, and regressions over style. Report only
  actionable issues introduced by the change, with file and line references,
  concrete impact, and a clear reason.
- Treat production security behavior as fail-closed. Flag changes that weaken
  TLS certificate validation or pinning, attestation, tamper detection, or
  platform-channel input validation without a documented, tested reason.
- Check Dart, Kotlin, and native C/C++ changes for platform-specific behavior,
  resource cleanup, and consistency with the public Flutter API.
- Expect focused tests for changed behavior, including relevant failure paths.
  Do not report missing tests as a finding when the behavior is already covered.
- Avoid speculative findings, duplicates, and non-actionable formatting or
  naming suggestions.
