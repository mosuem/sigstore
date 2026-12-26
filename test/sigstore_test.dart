// Copyright (c) 2026, the Dart project authors.  Please see the AUTHORS file
// for details. All rights reserved. Use of this source code is governed by a
// BSD-style license that can be found in the LICENSE file.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:sigstore/sigstore.dart';
import 'package:test/test.dart';

void main() {
  late String fixtureBundleJson;
  late List<int> artifactBytes;

  setUpAll(() async {
    final fixtureFile = File('test/fixtures/sample_bundle.json');
    fixtureBundleJson = await fixtureFile.readAsString();
    final artifactFile = File('test/fixtures/a.txt');
    artifactBytes = await artifactFile.readAsBytes();
  });

  group('SigstoreClient', () {
    test('creates client instance', () {
      final client = SigstoreClient.create();
      expect(client, isNotNull);
    });

    test('parses bundle from JSON and inspects metadata', () {
      final bundle = SigstoreBundle.fromJson(fixtureBundleJson);
      expect(bundle, isNotNull);

      final logIndex = bundle.getRekorLogIndex();
      expect(logIndex, equals(79571823));

      final exportedJson = bundle.toJson();
      expect(exportedJson, isNotNull);
      final decoded = jsonDecode(exportedJson) as Map<String, Object?>;
      expect(
        decoded['mediaType'],
        equals('application/vnd.dev.sigstore.bundle.v0.3+json'),
      );
    });

    test('throws SigstoreError on invalid bundle JSON', () {
      expect(
        () => SigstoreBundle.fromJson('not-a-valid-json'),
        throwsA(isA<SigstoreError>()),
      );
    });

    test('verifies artifact with policy', () {
      final client = SigstoreClient.create();
      final bundle = SigstoreBundle.fromJson(fixtureBundleJson);

      final policy = SigstoreVerificationPolicy.create(
        'https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main',
        'https://token.actions.githubusercontent.com',
        true,
        false,
        '',
        '',
      );

      final result = client.verify(artifactBytes, false, bundle, policy);

      expect(result.isValid(), isTrue);
      expect(
        result.verifiedIdentity(),
        equals(
          'https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main',
        ),
      );
      expect(
        result.verifiedIssuer(),
        equals('https://token.actions.githubusercontent.com'),
      );
    });

    test('refreshes trusted root from TUF repository', () async {
      final client = SigstoreClient.create();
      final tempDir = Directory.systemTemp.createTempSync('tuf_test');
      try {
        final trustedRootJson = await client.refreshTrustedRoot(
          'https://tuf-repo-cdn.sigstore.dev',
          tempDir.path,
        );
        expect(trustedRootJson, isNotEmpty);
        final decoded = jsonDecode(trustedRootJson) as Map<String, Object?>;
        expect(
          decoded['mediaType'],
          equals('application/vnd.dev.sigstore.trustedroot+json;version=0.1'),
        );
      } finally {
        tempDir.deleteSync(recursive: true);
      }
    });

    test('throws SigstoreError on invalid TUF repository URL', () async {
      final client = SigstoreClient.create();
      final tempDir = Directory.systemTemp.createTempSync('tuf_invalid_test');
      try {
        await expectLater(
          client.refreshTrustedRoot('not-a-valid-url', tempDir.path),
          throwsA(isA<SigstoreError>()),
        );
      } finally {
        tempDir.deleteSync(recursive: true);
      }
    });

    test('verify rejects out-of-range byte values in artifactBytes', () {
      final client = SigstoreClient.create();
      final bundle = SigstoreBundle.fromJson(fixtureBundleJson);
      final policy = SigstoreVerificationPolicy.create(
        'https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main',
        'https://token.actions.githubusercontent.com',
        true,
        false,
        '',
        '',
      );

      final validDigest = sha256.convert(artifactBytes).bytes;
      final ffIndex = validDigest.indexOf(255);
      expect(ffIndex, greaterThanOrEqualTo(0));

      final overRange = List<int>.from(validDigest)..[ffIndex] = 256;
      expect(
        () => client.verify(overRange, true, bundle, policy),
        throwsRangeError,
      );

      final underRange = List<int>.from(validDigest)..[0] = -1;
      expect(
        () => client.verify(underRange, true, bundle, policy),
        throwsRangeError,
      );
    });

    for (final statusCode in [403, 404]) {
      test(
        'refreshTrustedRoot ignores oversized HTTP $statusCode body '
        'during root rotation',
        () async {
          final client = SigstoreClient.create();
          final cacheDir = Directory.systemTemp.createTempSync(
            'tuf_oversized_${statusCode}_',
          );
          final upstreamClient = HttpClient();
          final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((req) async {
            try {
              final upstreamUri = Uri.parse(
                'https://tuf-repo-cdn.sigstore.dev${req.uri.path}',
              );
              final upReq = await upstreamClient.getUrl(upstreamUri);
              final upResp = await upReq.close();
              if (upResp.statusCode == 404) {
                await upResp.drain<void>();
                req.response.statusCode = statusCode;
                req.response.add(Uint8List(600 * 1024));
                await req.response.close();
              } else {
                req.response.statusCode = upResp.statusCode;
                await upResp.pipe(req.response);
              }
            } catch (_) {
              req.response.statusCode = 500;
              await req.response.close();
            }
          });
          try {
            final trustedRootJson = await client.refreshTrustedRoot(
              'http://127.0.0.1:${server.port}',
              cacheDir.path,
            );
            expect(trustedRootJson, isNotEmpty);
          } finally {
            upstreamClient.close(force: true);
            await server.close(force: true);
            cacheDir.deleteSync(recursive: true);
          }
        },
      );
    }

    test(
      'refreshTrustedRoot releases caller HttpClient connection '
      'on oversized Content-Length',
      () async {
        final client = SigstoreClient.create();
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        server.listen((req) async {
          if (req.uri.path == '/health') {
            req.response
              ..statusCode = 200
              ..write('ok');
            await req.response.close();
            return;
          }
          req.response.statusCode = 200;
          req.response.contentLength = 50 * 1024 * 1024;
          req.response.add(Uint8List(1024));
          await req.response.flush();
          await Future<void>.delayed(const Duration(seconds: 10));
          try {
            await req.response.close();
          } catch (_) {}
        });

        final callerClient = HttpClient()..maxConnectionsPerHost = 1;
        try {
          await expectLater(
            client.refreshTrustedRoot(
              'http://127.0.0.1:${server.port}',
              '',
              httpClient: callerClient,
            ),
            throwsA(isA<SigstoreError>()),
          );

          final req = await callerClient
              .getUrl(Uri.parse('http://127.0.0.1:${server.port}/health'))
              .timeout(const Duration(seconds: 2));
          final resp = await req.close().timeout(const Duration(seconds: 2));
          expect(await utf8.decodeStream(resp), equals('ok'));
        } finally {
          callerClient.close(force: true);
          await server.close(force: true);
        }
      },
    );
  });
}
