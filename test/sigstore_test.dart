// Copyright (c) 2026, the Dart project authors.  Please see the AUTHORS file
// for details. All rights reserved. Use of this source code is governed by a
// BSD-style license that can be found in the LICENSE file.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:sigstore/sigstore.dart';
import 'package:sigstore/src/bindings/lib.g.dart' show SigstoreTufUpdater;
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

    test(
      'refreshTrustedRoot normalizes RFC 3986 scheme, host, and default port',
      () async {
        final client = SigstoreClient.create();
        for (final url in [
          'HTTPS://tuf-repo-cdn.sigstore.dev',
          'https://TUF-REPO-CDN.SIGSTAGE.DEV',
          'https://tuf-repo-cdn.sigstage.dev:443',
        ]) {
          final tempDir = Directory.systemTemp.createTempSync('tuf_rfc3986_');
          try {
            final trustedRootJson = await client.refreshTrustedRoot(
              url,
              tempDir.path,
            );
            expect(trustedRootJson, isNotEmpty, reason: 'Failed for $url');
          } finally {
            tempDir.deleteSync(recursive: true);
          }
        }
      },
    );

    test('SigstoreTufUpdater.create rejects malformed URLs', () {
      SigstoreClient.create();
      for (final badUrl in [
        'https://',
        'https://foo bar',
        'https://[::1',
        'https://tuf-repo-cdn.sigstore.dev?foo=bar',
        'https://tuf-repo-cdn.sigstore.dev#frag',
      ]) {
        expect(
          () => SigstoreTufUpdater.create(badUrl, ''),
          throwsA(isA<SigstoreError>()),
          reason: 'Expected SigstoreError for "$badUrl"',
        );
      }
    });

    test(
      'SigstoreTufUpdater.poll is safe to call again after error or completion',
      () async {
        SigstoreClient.create();

        // Re-poll after error: must throw SigstoreError, not abort the VM.
        final errUpdater = SigstoreTufUpdater.create(
          'https://tuf-repo-cdn.sigstore.dev',
          '',
        );
        expect(errUpdater.poll(), isNotEmpty);
        errUpdater.provideError('simulated failure');
        expect(errUpdater.poll, throwsA(isA<SigstoreError>()));
        expect(errUpdater.poll, throwsA(isA<SigstoreError>()));

        // Re-poll after completion: must return empty string, not abort the VM.
        final okUpdater = SigstoreTufUpdater.create(
          'https://tuf-repo-cdn.sigstore.dev',
          '',
        );
        final httpClient = HttpClient();
        try {
          while (true) {
            final url = okUpdater.poll();
            if (url.isEmpty) break;
            final req = await httpClient.getUrl(Uri.parse(url));
            final resp = await req.close();
            final builder = BytesBuilder(copy: false);
            await resp.forEach(builder.add);
            okUpdater.provideResponse(resp.statusCode, builder.takeBytes());
          }
          expect(okUpdater.takeResult(), isNotEmpty);
          expect(okUpdater.poll(), isEmpty);
        } finally {
          httpClient.close(force: true);
        }
      },
    );

    test(
      'SigstoreVerifier.verify returns internalError before initBoring',
      () async {
        final script = File.fromUri(
          Directory.current.uri.resolve('.dart_tool/tmp_verify_uninit.dart'),
        );
        script.writeAsStringSync('''
import 'dart:io';
import 'package:sigstore/sigstore.dart';
import 'package:sigstore/src/bindings/lib.g.dart' show SigstoreVerifier;

void main() {
  final json = File('test/fixtures/sample_bundle.json').readAsStringSync();
  final artifact = File('test/fixtures/a.txt').readAsBytesSync();
  final bundle = SigstoreBundle.fromJson(json);
  final policy = SigstoreVerificationPolicy.create('', '', true, false, '', '');
  try {
    SigstoreVerifier.verify(artifact, false, bundle, policy);
    exit(2);
  } on SigstoreError catch (e) {
    if (e != SigstoreError.internalError) exit(3);
  }
}
''');
        try {
          final res = await Process.run(
            Platform.resolvedExecutable,
            ['run', script.path],
            workingDirectory: Directory.current.path,
          );
          expect(
            res.exitCode,
            equals(0),
            reason:
                'exit=${res.exitCode}\nstdout=${res.stdout}\n'
                'stderr=${res.stderr}',
          );
        } finally {
          if (script.existsSync()) script.deleteSync();
        }
      },
    );
  });
}
