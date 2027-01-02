// PIN module: the Dart side of the native PIN capture (Android: com.app.fortress.pin).
//
// Nothing here ever carries a digit: only field names, counts, yes/no, ciphertext and codes.
// The digits, the clear PIN, the clear PIN block and the one-time transport key stay native
// and are wiped there. Show the keypad, digits field and PIN View with the platform view
// types in [FortressPinViews] (Hybrid Composition on Android).

import 'dart:math';

import 'package:flutter/services.dart';

const MethodChannel _channel = MethodChannel('app_fortress/pin');

/// Platform view types registered by app_fortress for the PIN module.
abstract final class FortressPinViews {
  static const String keypad = 'app_fortress/pin_keypad';
  static const String digits = 'app_fortress/pin_digits';
  static const String reveal = 'app_fortress/pin_reveal';
}

/// Receives the native PIN screen events (counts, focus, done, wiped, refused).
abstract interface class PinCaptureListener {
  void onFieldChanged(String field, int length, bool complete);
  void onFocusChanged(String? field);
  void onDone(String field);
  void onWiped(String reason);
  void onRefused(String errorCode);
  void onRevealChanged(String field, bool shown);
}

/// The native PIN capture and PIN View, driven by id. Ciphertext only.
abstract final class FortressPin {
  static final Map<String, PinCaptureListener> _listeners = {};
  static bool _handlerSet = false;
  static final Random _random = Random.secure();

  /// A fresh, unguessable id for a PIN screen or a View widget.
  static String newId(String prefix) =>
      '$prefix-${List.generate(12, (_) => _random.nextInt(16).toRadixString(16)).join()}';

  static void listen(String captureId, PinCaptureListener listener) {
    _listeners[captureId] = listener;
    if (_handlerSet) return;
    _handlerSet = true;
    _channel.setMethodCallHandler((call) async {
      final args = Map<String, dynamic>.from(call.arguments as Map);
      final l = _listeners[args['capture']];
      if (l == null) return null;
      switch (call.method) {
        case 'onFieldChanged':
          l.onFieldChanged(
            args['field'] as String,
            args['length'] as int,
            args['complete'] as bool,
          );
        case 'onFocusChanged':
          l.onFocusChanged(args['field'] as String?);
        case 'onDone':
          l.onDone(args['field'] as String);
        case 'onWiped':
          l.onWiped(args['reason'] as String);
        case 'onRefused':
          l.onRefused(args['errorCode'] as String);
        case 'onRevealChanged':
          l.onRevealChanged(args['field'] as String, args['shown'] as bool);
      }
      return null;
    });
  }

  static void unlisten(String captureId) => _listeners.remove(captureId);

  // --------------------------------------------------------------------------- PIN screens

  static Future<void> createCapture(String id, int pinLength, bool strict) =>
      _channel.invokeMethod('createCapture', {
        'capture': id,
        'pinLength': pinLength,
        'strictDeviceIntegrity': strict,
      });

  static Future<void> disposeCapture(String id) =>
      _channel.invokeMethod('disposeCapture', {'capture': id});

  static Future<void> addField(String id, String field) =>
      _channel.invokeMethod('addField', {'capture': id, 'field': field});

  static Future<void> removeField(String id, String field) =>
      _channel.invokeMethod('removeField', {'capture': id, 'field': field});

  static Future<void> reveal(String id, String field, bool show) => _channel
      .invokeMethod('reveal', {'capture': id, 'field': field, 'show': show});

  static Future<void> focus(String id, String field) =>
      _channel.invokeMethod('focus', {'capture': id, 'field': field});

  static Future<void> clearField(String id, String field) =>
      _channel.invokeMethod('clearField', {'capture': id, 'field': field});

  static Future<void> clearAll(String id) =>
      _channel.invokeMethod('clearAll', {'capture': id});

  static Future<bool> isComplete(String id, String field) async =>
      await _channel.invokeMethod<bool>('isComplete', {
        'capture': id,
        'field': field,
      }) ??
      false;

  static Future<bool> fieldsMatch(String id, String a, String b) async =>
      await _channel.invokeMethod<bool>('fieldsMatch', {
        'capture': id,
        'a': a,
        'b': b,
      }) ??
      false;

  /// Ciphertext only: {wrappedTransportKeyBase64, pinBlockBase64}. Throws PlatformException(code).
  static Future<Map<String, String>> encryptNewPin(
    String method,
    String id,
    String newField,
    String confirmField,
    String rsaPublicKey,
  ) async => _strings(
    await _channel.invokeMethod<Map>(method, {
      'capture': id,
      'newField': newField,
      'confirmField': confirmField,
      'rsaPublicKey': rsaPublicKey,
    }),
  );

  /// Ciphertext only: {wrappedTransportKeyBase64, oldPinBlockBase64, newPinBlockBase64}.
  static Future<Map<String, String>> encryptChange(
    String id,
    String oldField,
    String newField,
    String confirmField,
    String rsaPublicKey,
  ) async => _strings(
    await _channel.invokeMethod<Map>('encryptChange', {
      'capture': id,
      'oldField': oldField,
      'newField': newField,
      'confirmField': confirmField,
      'rsaPublicKey': rsaPublicKey,
    }),
  );

  // ------------------------------------------------------------------------------ PIN View

  /// The one-time key stays in the native view; this returns only its RSA-wrapped copy.
  static Future<String> prepareReveal(
    String viewId,
    String rsaPublicKey,
  ) async =>
      await _channel.invokeMethod<String>('prepareReveal', {
        'view': viewId,
        'rsaPublicKey': rsaPublicKey,
      }) ??
      (throw PlatformException(code: 'SDK_INTERNAL_ERROR'));

  /// The native view decrypts and displays the PIN itself.
  static Future<void> showPin(String viewId, String pinBlock) =>
      _channel.invokeMethod('showPin', {'view': viewId, 'pinBlock': pinBlock});

  static Future<void> clearReveal(String viewId) async {
    try {
      await _channel.invokeMethod('clearReveal', {'view': viewId});
    } on PlatformException {
      // The view may already be gone.
    }
  }

  static Map<String, String> _strings(Map? m) {
    if (m == null) throw PlatformException(code: 'SDK_INTERNAL_ERROR');
    return m.map((k, v) => MapEntry(k as String, v as String));
  }
}
