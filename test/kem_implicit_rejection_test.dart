import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';
import 'package:test/test.dart';

/// Deterministic public seed material; this test must run on every backend.
Uint8List _seed(int length, int start) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = (start + i) & 0xFF;
  }
  return out;
}

void main() {
  final levels = <String, KyberKem>{
    'ML-KEM-512': PqcKem.kyber512,
    'ML-KEM-768': PqcKem.kyber768,
    'ML-KEM-1024': PqcKem.kyber1024,
  };

  for (final entry in levels.entries) {
    test('${entry.key} implicitly rejects with J(z || c)', () {
      final kem = entry.value;
      final (pk, sk) = kem.generateKeyPair(_seed(64, 1));
      final (ct, _) = kem.encapsulate(pk, _seed(32, 2));
      final tampered = Uint8List.fromList(ct)..[0] ^= 0x01;
      final z = Uint8List.sublistView(sk, sk.length - 32);
      final input = Uint8List(z.length + tampered.length)
        ..setAll(0, z)
        ..setAll(z.length, tampered);

      expect(kem.decapsulate(sk, tampered), Shake256.shake(input, 32));
    });
  }
}
