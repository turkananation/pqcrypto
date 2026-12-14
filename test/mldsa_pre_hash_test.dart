import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';
import 'package:test/test.dart';

void main() {
  final message = Uint8List.fromList(List<int>.generate(64, (index) => index));

  test('every approved pre-hash has the FIPS 204 OID and output length', () {
    const table = <MlDsaPreHash, (int, int)>{
      MlDsaPreHash.sha224: (0x04, 28),
      MlDsaPreHash.sha256: (0x01, 32),
      MlDsaPreHash.sha384: (0x02, 48),
      MlDsaPreHash.sha512: (0x03, 64),
      MlDsaPreHash.sha512224: (0x05, 28),
      MlDsaPreHash.sha512256: (0x06, 32),
      MlDsaPreHash.sha3224: (0x07, 28),
      MlDsaPreHash.sha3256: (0x08, 32),
      MlDsaPreHash.sha3384: (0x09, 48),
      MlDsaPreHash.sha3512: (0x0A, 64),
      MlDsaPreHash.shake128: (0x0B, 32),
      MlDsaPreHash.shake256: (0x0C, 64),
    };
    expect(table.length, MlDsaPreHash.values.length);
    for (final entry in table.entries) {
      final oid = entry.key.oid;
      expect(oid.sublist(0, 10), <int>[
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
      ], reason: '${entry.key} OID prefix');
      expect(oid[10], entry.value.$1, reason: '${entry.key} OID');
      expect(
        entry.key.digest(message).length,
        entry.value.$2,
        reason: '${entry.key} digest length',
      );
    }
  });

  test('the default pre-hash is the level-bound SHA-2 selection', () {
    for (final (params, expected) in <(DilithiumParams, MlDsaPreHash)>[
      (DilithiumParams.mlDsa44, MlDsaPreHash.sha256),
      (DilithiumParams.mlDsa65, MlDsaPreHash.sha384),
      (DilithiumParams.mlDsa87, MlDsaPreHash.sha512),
    ]) {
      final (_, sk) = MlDsa.generateKeyPairSeeded(params, Uint8List(32));
      final ctx = Uint8List.fromList(<int>[1, 2, 3]);
      final byDefault = MlDsa.hashSign(
        sk,
        message,
        params,
        ctx: ctx,
        rnd: Uint8List(32),
      );
      final explicit = MlDsa.hashSign(
        sk,
        message,
        params,
        preHash: expected,
        ctx: ctx,
        rnd: Uint8List(32),
      );
      expect(byDefault, explicit, reason: params.name);
    }
  });

  test('every pre-hash signs and verifies on every parameter set', () {
    for (final params in <DilithiumParams>[
      DilithiumParams.mlDsa44,
      DilithiumParams.mlDsa65,
      DilithiumParams.mlDsa87,
    ]) {
      final (pk, sk) = MlDsa.generateKeyPairSeeded(params, Uint8List(32));
      for (final preHash in MlDsaPreHash.values) {
        final signature = MlDsa.hashSign(
          sk,
          message,
          params,
          preHash: preHash,
          rnd: Uint8List(32),
        );
        expect(
          MlDsa.hashVerify(pk, message, signature, params, preHash: preHash),
          isTrue,
          reason: '${params.name} $preHash',
        );
      }
    }
  });
}
