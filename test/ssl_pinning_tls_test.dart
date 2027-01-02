import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:app_fortress/src/protection/ssl_pinning.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

// Computed with OpenSSL (see the command on CertificatePinGenerator), so these
// tests don't depend on the package's own hashing.
// macOS rejects certificates valid for more than 825 days, so the ones in
// test/certs expire in March 2029. Reissue them with the same keys, then update
// goodCertificateHash.
const goodPin = 'a4oFETwZOCHQKKDiN+OwVGlDsxN9yI7CW95TunNO+Zo=';
const otherPin = 'UGbb71k0evsoWqO8fSXWyb/jUHGmkqYTebGW0IpWdzQ=';
const goodCertificateHash = 'dGIBqqemUJMS8/nBUrOjnsBb6TUVqcJ89HlF/LJbANg=';

/// Real TLS connections to local servers. The test CA stands in for a public
/// CA, so its certificates pass normal validation.
void main() {
  final servers = <HttpServer>[];
  var requests = 0;

  setUp(() => requests = 0);
  tearDown(() async {
    for (final server in servers) {
      await server.close(force: true);
    }
    servers.clear();
  });

  Future<Uri> serve(String certificate, {String key = 'good'}) async {
    final server = await HttpServer.bindSecure(
      'localhost',
      0,
      SecurityContext()
        ..useCertificateChain('test/certs/$certificate.pem')
        ..usePrivateKey('test/certs/$key.key'),
    );
    servers.add(server);
    server.listen(
      (request) {
        requests++;
        request.response.write('ok');
        request.response.close();
      },
      onError: (_) {}, // Handshakes the client rejected
    );
    return Uri.parse('https://localhost:${server.port}/');
  }

  SecurityContext trusted() => SecurityContext()
    ..setTrustedCertificates('test/certs/ca.pem');

  Future<int> get(Uri url, CertificatePinConfig config) async {
    final pinned = PinnedHttpClient(config: config, context: trusted());
    try {
      return (await pinned.client.get(url)).statusCode;
    } finally {
      pinned.close();
    }
  }

  CertificatePinConfig pinTo(List<String> pins, {String host = 'localhost'}) =>
      CertificatePinConfig.production(pins: {host: pins});

  Future<void> expectRejected(Future<int> response) async {
    await expectLater(response, throwsA(isA<HandshakeException>()));
    expect(requests, 0, reason: 'no request may reach a rejected server');
  }

  group('pinned host', () {
    test('accepts the pinned key', () async {
      expect(await get(await serve('good'), pinTo([goodPin])), 200);
    });

    test('accepts a match on a backup pin', () async {
      expect(await get(await serve('good'), pinTo([otherPin, goodPin])), 200);
    });

    test('accepts a full certificate hash', () async {
      expect(
        await get(await serve('good'), pinTo([goodCertificateHash])),
        200,
      );
    });

    test('matches the configured hostname case-insensitively', () async {
      final config = pinTo([goodPin], host: 'LocalHost');
      await expectRejected(
        get(await serve('other_key', key: 'other'), config),
      );
      expect(await get(await serve('good'), config), 200);
    });

    test('rejects a CA-trusted certificate with another key', () async {
      await expectRejected(
        get(await serve('other_key', key: 'other'), pinTo([goodPin])),
      );
    });

    test('says so when the pin came from the old generator', () async {
      // Before 1.1.0 it hashed only the header of the key, which is the same
      // for every 2048-bit RSA key, so the pin must not be accepted.
      final oldPin = base64.encode(
        sha256.convert([0x30, 0x82, 0x01, 0x22]).bytes,
      );
      await expectLater(
        get(await serve('good'), pinTo([oldPin])),
        throwsA(
          isA<HandshakeException>().having(
            (e) => e.message,
            'message',
            contains('before 1.1.0'),
          ),
        ),
      );
      await expectLater(
        get(await serve('good'), pinTo([otherPin])),
        throwsA(
          isA<HandshakeException>().having(
            (e) => e.message,
            'message',
            isNot(contains('before 1.1.0')),
          ),
        ),
      );
      expect(requests, 0);
    });

    test('rejects every server when no usable pin is configured', () async {
      final url = await serve('good');
      await expectRejected(get(url, pinTo(['garbage'])));
      await expectRejected(get(url, pinTo([])));
    });
  });

  group('a matching pin does not excuse', () {
    test('an untrusted certificate', () async {
      await expectRejected(get(await serve('self_signed'), pinTo([goodPin])));
    });

    test('an expired certificate', () async {
      await expectRejected(get(await serve('expired'), pinTo([goodPin])));
    });

    test('a certificate for another hostname', () async {
      await expectRejected(get(await serve('wrong_host'), pinTo([goodPin])));
    });
  });

  group('unpinned host', () {
    final config = pinTo([goodPin], host: 'api.example.com');

    test('gets normal TLS validation', () async {
      expect(await get(await serve('good'), config), 200);
      requests = 0;
      await expectRejected(get(await serve('self_signed'), config));
    });

    test('is rejected with blockUnpinnedHosts', () async {
      await expectRejected(
        get(
          await serve('good'),
          CertificatePinConfig.production(
            pins: const {},
            blockUnpinnedHosts: true,
          ),
        ),
      );
    });
  });

  group('plain HTTP', () {
    Future<Uri> servePlain() async {
      final server = await HttpServer.bind('localhost', 0);
      servers.add(server);
      server.listen((request) {
        requests++;
        request.response.close();
      });
      return Uri.parse('http://localhost:${server.port}/');
    }

    test('is rejected for a pinned host', () async {
      await expectRejected(get(await servePlain(), pinTo([goodPin])));
    });

    test('is rejected for any host with blockUnpinnedHosts', () async {
      await expectRejected(
        get(
          await servePlain(),
          CertificatePinConfig.production(
            pins: const {},
            blockUnpinnedHosts: true,
          ),
        ),
      );
    });

    test('is rejected when a pinned host redirects to it', () async {
      final target = await servePlain();
      final server = await HttpServer.bindSecure(
        'localhost',
        0,
        SecurityContext()
          ..useCertificateChain('test/certs/good.pem')
          ..usePrivateKey('test/certs/good.key'),
      );
      servers.add(server);
      server.listen((request) => request.response.redirect(target));
      await expectRejected(
        get(
          Uri.parse('https://localhost:${server.port}/'),
          pinTo([goodPin]),
        ),
      );
    });

    test('is allowed for an unpinned host', () async {
      expect(
        await get(
          await servePlain(),
          pinTo([goodPin], host: 'api.example.com'),
        ),
        200,
      );
    });

    group('with blockPlainHttp', () {
      final config = CertificatePinConfig.production(
        pins: const {
          'api.example.com': [goodPin],
        },
        blockPlainHttp: true,
      );

      test('is rejected for an unpinned host', () async {
        await expectRejected(get(await servePlain(), config));
      });

      test('is rejected even with allowOnFailure', () async {
        await expectRejected(
          get(
            await servePlain(),
            const CertificatePinConfig(
              pins: {},
              allowOnFailure: true,
              blockPlainHttp: true,
            ),
          ),
        );
      });

      test('HTTPS to an unpinned host still works', () async {
        expect(await get(await serve('good'), config), 200);
      });
    });

    test('is allowed for a pinned host with allowOnFailure', () async {
      const config = CertificatePinConfig(
        pins: {
          'localhost': [goodPin],
        },
        allowOnFailure: true,
      );
      expect(await get(await servePlain(), config), 200);
    });
  });

  group('allowOnFailure', () {
    test('allows a pin mismatch', () async {
      const config = CertificatePinConfig(
        pins: {
          'localhost': [otherPin],
        },
        allowOnFailure: true,
      );
      expect(await get(await serve('good'), config), 200);
    });

    test('does not allow an untrusted certificate', () async {
      final url = await serve('self_signed');
      await expectRejected(get(url, CertificatePinConfig.development()));
      await expectRejected(
        get(
          url,
          const CertificatePinConfig(
            pins: {
              'localhost': [goodPin],
            },
            allowOnFailure: true,
          ),
        ),
      );
    });
  });

  group('legacy certificates', () {
    CertificatePinConfig legacy(List<int> bytes) =>
        CertificatePinConfig.production(
          pins: const {},
          legacyCertificates: {'localhost': Uint8List.fromList(bytes)},
        );

    test('PEM chain matches its first certificate only', () async {
      final config = legacy([
        ...File('test/certs/good.pem').readAsBytesSync(),
        ...File('test/certs/ca.pem').readAsBytesSync(),
      ]);
      await expectRejected(
        get(await serve('other_key', key: 'other'), config),
      );
      expect(await get(await serve('good'), config), 200);
    });

    test('empty bytes (asset failed to load) reject the host', () async {
      await expectRejected(get(await serve('good'), legacy([])));
    });
  });

  group('PinnedHttpOverrides', () {
    HttpClient newClient(
      CertificatePinConfig config, {
      PinMismatchCallback? onPinMismatch,
    }) {
      final client = PinnedHttpOverrides(
        config: config,
        onPinMismatch: onPinMismatch,
      ).createHttpClient(trusted());
      addTearDown(() => client.close(force: true));
      return client;
    }

    Future<int> getWith(HttpClient client, Uri url) async {
      final response = await (await client.getUrl(url)).close();
      await response.drain<void>();
      return response.statusCode;
    }

    test('pins clients created through HttpOverrides.global', () async {
      final previous = HttpOverrides.current;
      HttpOverrides.global = PinnedHttpOverrides(config: pinTo([goodPin]));
      addTearDown(() => HttpOverrides.global = previous);

      final client = HttpClient(context: trusted());
      addTearDown(() => client.close(force: true));
      await expectRejected(
        getWith(client, await serve('other_key', key: 'other')),
      );
      expect(await getWith(client, await serve('good')), 200);
    });

    test('a permissive badCertificateCallback does not bypass pins', () async {
      final client = newClient(pinTo([goodPin]))
        ..badCertificateCallback = (_, __, ___) => true;
      await expectRejected(
        getWith(client, await serve('other_key', key: 'other')),
      );
      await expectRejected(getWith(client, await serve('self_signed')));
    });

    test('reports a blocked host once, with the key the server sent', () async {
      final reports = <(String, String?, String?)>[];
      final client = newClient(
        pinTo([goodPin]),
        onPinMismatch: (host, pin, issuer) => reports.add((host, pin, issuer)),
      );
      final url = await serve('other_key', key: 'other');
      await expectRejected(getWith(client, url));
      await expectRejected(getWith(client, url));
      expect(reports, hasLength(1));
      expect(reports.single.$1, 'localhost');
      expect(reports.single.$2, otherPin);
      expect(reports.single.$3, isNotEmpty);
    });

    test('still rejects the connection when onPinMismatch throws', () async {
      final client = newClient(
        pinTo([goodPin]),
        onPinMismatch: (_, __, ___) => throw StateError('reporter failed'),
      );
      await expectRejected(
        getWith(client, await serve('other_key', key: 'other')),
      );
    });

    test('does not report anything a pin did not block', () async {
      var reports = 0;
      void count(String host, String? pin, String? issuer) => reports++;

      final pinned = newClient(pinTo([goodPin]), onPinMismatch: count);
      expect(await getWith(pinned, await serve('good')), 200);
      requests = 0;
      await expectRejected(getWith(pinned, await serve('self_signed')));

      final lenient = newClient(
        const CertificatePinConfig(
          pins: {
            'localhost': [otherPin],
          },
          allowOnFailure: true,
        ),
        onPinMismatch: count,
      );
      expect(await getWith(lenient, await serve('good')), 200);

      requests = 0;
      final unlisted = newClient(
        const CertificatePinConfig(pins: {}, blockUnpinnedHosts: true),
        onPinMismatch: count,
      );
      await expectRejected(getWith(unlisted, await serve('good')));
      expect(reports, 0);
    });

    test('refuses a pinned host through an app-configured proxy', () async {
      final client = newClient(pinTo([goodPin]))
        ..findProxy = (_) => 'PROXY localhost:1';
      await expectRejected(getWith(client, await serve('good')));
    });

    // WebSocket.connect passes port 0 for ws:// and wss:// URLs without a port.
    group('port 0 means the default port', () {
      Uri withoutPort(String scheme) =>
          Uri(scheme: scheme, host: 'localhost', port: 0, path: '/');

      test('80 for HTTP', () async {
        int? connectedPort;
        await IOOverrides.runZoned(
          () => expectLater(
            getWith(
              newClient(const CertificatePinConfig(pins: {})),
              withoutPort('http'),
            ),
            throwsA(isA<SocketException>()),
          ),
          socketStartConnect: (host, port, {sourceAddress, sourcePort = 0}) {
            connectedPort = port;
            throw const SocketException('stopped by the test');
          },
        );
        expect(connectedPort, 80);
      });

      test('443 for HTTPS', () async {
        // 192.0.2.1 is reserved for documentation and never answers, so the
        // connection times out with an error that names the port.
        final client = newClient(pinTo([goodPin], host: '192.0.2.1'))
          ..connectionTimeout = const Duration(milliseconds: 200);
        await expectLater(
          getWith(client, withoutPort('https').replace(host: '192.0.2.1')),
          throwsA(
            isA<SocketException>().having(
              (e) => e.message,
              'message',
              contains('port: 443'),
            ),
          ),
        );
      });
    });

    test('applies connectionTimeout to the handshake', () async {
      final silent = await ServerSocket.bind('localhost', 0);
      addTearDown(silent.close);
      silent.listen((_) {});
      final client = newClient(pinTo([goodPin]))
        ..connectionTimeout = const Duration(milliseconds: 200);
      await expectLater(
        getWith(client, Uri.parse('https://localhost:${silent.port}/'))
            .timeout(const Duration(seconds: 5)),
        throwsA(isA<SocketException>()),
      );
    });
  });
}
