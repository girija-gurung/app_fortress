import Flutter

/// PIN module on iOS: the channel `app_fortress/pin`, same methods as Android
/// (createCapture, addField, encryptSet, encryptChange, prepareReveal, showPin, ...).
///
/// Not implemented yet: every call answers PIN_NOT_SUPPORTED. To implement it, keep the
/// Android contract and its rules: digits, the clear PIN, the clear PIN block and the
/// one-time transport key stay native and are wiped; Dart receives only counts, yes/no,
/// ciphertext, the wrapped key and error codes. The views app_fortress/pin_keypad,
/// app_fortress/pin_digits and app_fortress/pin_reveal are registered when implemented.
final class PinChannel: NSObject {

    static let channelName = "app_fortress/pin"

    static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: channelName, binaryMessenger: registrar.messenger())
        channel.setMethodCallHandler { _, result in
            result(FlutterError(code: "PIN_NOT_SUPPORTED",
                                message: "The PIN module is not available on iOS yet",
                                details: nil))
        }
    }
}
