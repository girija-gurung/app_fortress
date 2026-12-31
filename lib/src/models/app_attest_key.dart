/// A new App Attest key and Apple's proof that it belongs to your app (iOS)
class AppAttestKey {
  /// Save this only after your server accepts [attestation]
  final String keyId;

  /// Apple's attestation object (base64) to send to your server
  final String attestation;

  const AppAttestKey({required this.keyId, required this.attestation});

  @override
  String toString() => 'AppAttestKey(keyId: $keyId)';
}
