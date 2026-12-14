import 'dart:typed_data';

import '../../common/keccak.dart' as keccak;
import '../../common/sha2.dart' as sha2;

/// Approved HashML-DSA pre-hash functions from FIPS 204 Table 2.
///
/// Each value carries its DER-encoded object identifier and its fixed output
/// length. [MlDsa.hashSign] and [MlDsa.hashVerify] accept one of these; when
/// none is given they use the pre-hash bound to the parameter set (SHA-256 for
/// ML-DSA-44, SHA-384 for ML-DSA-65, SHA-512 for ML-DSA-87).
enum MlDsaPreHash {
  sha224(0x04, 28),
  sha256(0x01, 32),
  sha384(0x02, 48),
  sha512(0x03, 64),
  sha512224(0x05, 28),
  sha512256(0x06, 32),
  sha3224(0x07, 28),
  sha3256(0x08, 32),
  sha3384(0x09, 48),
  sha3512(0x0A, 64),
  shake128(0x0B, 32),
  shake256(0x0C, 64);

  const MlDsaPreHash(this._oidLastByte, this.digestBytes);

  final int _oidLastByte;

  /// Output length of the pre-hash in bytes, fixed by FIPS 204 Table 2.
  final int digestBytes;

  /// DER-encoded object identifier for this pre-hash.
  Uint8List get oid => Uint8List.fromList(<int>[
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
    _oidLastByte,
  ]);

  /// `PH(M)` for this pre-hash.
  Uint8List digest(Uint8List message) => switch (this) {
    sha224 => sha2.sha224(message),
    sha256 => sha2.sha256(message),
    sha384 => sha2.sha384(message),
    sha512 => sha2.sha512(message),
    sha512224 => sha2.sha512224(message),
    sha512256 => sha2.sha512256(message),
    sha3224 => keccak.sha3224(message),
    sha3256 => keccak.sha3256(message),
    sha3384 => keccak.sha3384(message),
    sha3512 => keccak.sha3512(message),
    shake128 => keccak.shake128(message, digestBytes),
    shake256 => keccak.shake256(message, digestBytes),
  };
}
