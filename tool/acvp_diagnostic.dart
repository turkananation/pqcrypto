// Non-failing ACVP diagnostic: reports every mismatching case.
//
// Run: dart run tool/acvp_diagnostic.dart
//
// Uses the best-known ACVP bit convention (whole bytes in absorption order,
// final partial byte left-aligned) and the SP 800-185 bit-string
// construction. It never fails; it prints a per-family tally and one line per
// mismatch so the CI log shows exactly which cases disagree.
//
// ignore_for_file: avoid_print
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';
import 'package:pqcrypto/src/common/keccak.dart';

const String _root = 'test/data/ACVP';
const int _maxMismatchLines = 400;

Map<String, dynamic> _load(String path) {
  return jsonDecode(File('$_root/$path').readAsStringSync())
      as Map<String, dynamic>;
}

List<Map<String, dynamic>> _groups(Map<String, dynamic> set) {
  return (set['testGroups'] as List<dynamic>).cast<Map<String, dynamic>>();
}

List<Map<String, dynamic>> _tests(Map<String, dynamic> group) {
  return (group['tests'] as List<dynamic>).cast<Map<String, dynamic>>();
}

Uint8List _hex(String value) {
  final out = Uint8List(value.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _toHex(Uint8List bytes) {
  final output = StringBuffer();
  for (final byte in bytes) {
    output.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return output.toString();
}

List<int> _bytesToBits(Uint8List bytes) {
  return [
    for (var i = 0; i < bytes.length * 8; i++) (bytes[i >> 3] >> (i & 7)) & 1,
  ];
}

/// Whole bytes in absorption order, final partial byte left-aligned.
List<int> _fieldBits(String hexField, int bitLength) {
  final bytes = _hex(hexField);
  final full = bitLength ~/ 8;
  final r = bitLength % 8;
  return [
    for (var i = 0; i < full * 8; i++) (bytes[i >> 3] >> (i & 7)) & 1,
    for (var j = 0; j < r; j++) (bytes[full] >> (8 - r + j)) & 1,
  ];
}

List<int> _leftEncodeBits(int x) => _bytesToBits(leftEncode(x));

List<int> _rightEncodeBits(int x) => _bytesToBits(rightEncode(x));

List<int> _encodeStringBits(List<int> bits) => [
  ..._leftEncodeBits(bits.length),
  ...bits,
];

List<int> _bytepadBits(List<int> bits, int w) {
  final out = <int>[..._leftEncodeBits(w), ...bits];
  final remainder = out.length % (8 * w);
  if (remainder != 0) {
    out.addAll(List<int>.filled(8 * w - remainder, 0));
  }
  return out;
}

Uint8List _cshakeBits({
  required List<int> messageBits,
  required int rateBytes,
  required int outputBits,
  List<int> functionName = const <int>[],
  List<int> customization = const <int>[],
}) {
  final fallback = functionName.isEmpty && customization.isEmpty;
  final input = fallback
      ? messageBits
      : <int>[
          ..._bytepadBits(<int>[
            ..._encodeStringBits(functionName),
            ..._encodeStringBits(customization),
          ], rateBytes),
          ...messageBits,
        ];
  return fips202AbsorbBits(
    messageBits: input,
    rateBytes: rateBytes,
    suffixBits: fallback ? const <int>[1, 1, 1, 1] : const <int>[0, 0],
    outputBytes: (outputBits + 7) >> 3,
  );
}

bool _outputMatches(Uint8List got, Uint8List want, int outputBits) {
  final full = outputBits ~/ 8;
  final r = outputBits % 8;
  for (var i = 0; i < full; i++) {
    if (got[i] != want[i]) return false;
  }
  if (r != 0) {
    final actualValue = got[full] & ((1 << r) - 1);
    final expectedValue = want[full] >> (8 - r);
    if (actualValue != expectedValue) return false;
  }
  return true;
}

Uint8List _customization(
  Map<String, dynamic> group,
  Map<String, dynamic> test,
) {
  if (group['hexCustomization'] == true) {
    return _hex(test['customizationHex'] as String? ?? '');
  }
  return Uint8List.fromList(
    utf8.encode(test['customization'] as String? ?? ''),
  );
}

final Map<String, List<String>> _mismatches = <String, List<String>>{};
final Map<String, List<int>> _tally = <String, List<int>>{};

void _record(String family, String label, bool matched, String detail) {
  final counts = _tally.putIfAbsent(family, () => <int>[0, 0]);
  if (matched) {
    counts[0]++;
  } else {
    counts[1]++;
    final lines = _mismatches.putIfAbsent(family, () => <String>[]);
    if (lines.length < _maxMismatchLines) {
      lines.add('$label $detail');
    } else if (lines.length == _maxMismatchLines) {
      lines.add('... more mismatches omitted ...');
    }
  }
}

void _report(String family) {
  final counts = _tally[family] ?? <int>[0, 0];
  print(
    '$family: match=${counts[0]} mismatch=${counts[1]} '
    'total=${counts[0] + counts[1]}',
  );
  for (final line in _mismatches[family] ?? <String>[]) {
    print('  MISMATCH $line');
  }
}

void main() {
  print('ACVP diagnostic: best-known convention, non-failing');
  _cshake();
  _tupleHash();
  _kmac();
  _parallelHash();
  print('');
  for (final family in _tally.keys) {
    _report(family);
  }
}

void _cshake() {
  for (final (directory, rate) in <(String, int)>[
    ('cSHAKE-128-1.0', 168),
    ('cSHAKE-256-1.0', 136),
  ]) {
    final prompt = _load('$directory/prompt.json');
    final results = _load('$directory/expectedResults.json');
    final promptGroups = _groups(prompt);
    final resultGroups = _groups(results);
    for (var i = 0; i < promptGroups.length; i++) {
      final group = promptGroups[i];
      final expected = {for (final t in _tests(resultGroups[i])) t['tcId']: t};
      for (final t in _tests(group)) {
        if (t['outLen'] == null) continue;
        final fn = Uint8List.fromList(
          utf8.encode(t['functionName'] as String? ?? ''),
        );
        final s = _customization(group, t);
        final outLen = t['outLen'] as int;
        final got = _cshakeBits(
          messageBits: _fieldBits(t['msg'] as String, t['len'] as int),
          rateBytes: rate,
          outputBits: outLen,
          functionName: _bytesToBits(fn),
          customization: _bytesToBits(s),
        );
        final want = _hex(expected[t['tcId']]!['md'] as String);
        _record(
          directory,
          'tgId=${group['tgId']} tcId=${t['tcId']}',
          _outputMatches(got, want, outLen),
          'len=${t['len']} outLen=$outLen',
        );
      }
    }
  }
}

void _tupleHash() {
  for (final (directory, is128) in <(String, bool)>[
    ('TupleHash-128-1.0', true),
    ('TupleHash-256-1.0', false),
  ]) {
    final prompt = _load('$directory/prompt.json');
    final results = _load('$directory/expectedResults.json');
    final promptGroups = _groups(prompt);
    final resultGroups = _groups(results);
    for (var i = 0; i < promptGroups.length; i++) {
      final group = promptGroups[i];
      final xof = group['xof'] as bool;
      final expected = {for (final t in _tests(resultGroups[i])) t['tcId']: t};
      for (final t in _tests(group)) {
        if (t['outLen'] == null) continue;
        final elements = <Uint8List>[
          for (final element in t['tuple'] as List<dynamic>)
            _hex(element as String),
        ];
        final outLen = t['outLen'] as int;
        final s = _customization(group, t);
        final got = is128
            ? (xof
                  ? TupleHashXof128.hash(
                      elements,
                      outputLength: outLen ~/ 8,
                      customization: s,
                    )
                  : TupleHash128.hash(
                      elements,
                      outputLength: outLen ~/ 8,
                      customization: s,
                    ))
            : (xof
                  ? TupleHashXof256.hash(
                      elements,
                      outputLength: outLen ~/ 8,
                      customization: s,
                    )
                  : TupleHash256.hash(
                      elements,
                      outputLength: outLen ~/ 8,
                      customization: s,
                    ));
        _record(
          directory,
          'tgId=${group['tgId']} tcId=${t['tcId']}',
          _toHex(got) == _toHex(_hex(expected[t['tcId']]!['md'] as String)),
          'outLen=$outLen',
        );
      }
    }
  }
}

void _kmac() {
  for (final (directory, rate) in <(String, int)>[
    ('KMAC-128-1.0', 168),
    ('KMAC-256-1.0', 136),
  ]) {
    final prompt = _load('$directory/prompt.json');
    final results = _load('$directory/expectedResults.json');
    final promptGroups = _groups(prompt);
    final resultGroups = _groups(results);
    for (var i = 0; i < promptGroups.length; i++) {
      final group = promptGroups[i];
      final xof = group['xof'] as bool;
      final isMvt = group['testType'] == 'MVT';
      final expected = {for (final t in _tests(resultGroups[i])) t['tcId']: t};
      for (final t in _tests(group)) {
        final keyBits = _fieldBits(t['key'] as String, t['keyLen'] as int);
        final msgBits = _fieldBits(t['msg'] as String, t['msgLen'] as int);
        final macLen = t['macLen'] as int;
        final s = _customization(group, t);
        final input = <int>[
          ..._bytepadBits(_encodeStringBits(keyBits), rate),
          ...msgBits,
          ..._rightEncodeBits(xof ? 0 : macLen),
        ];
        final got = _cshakeBits(
          messageBits: input,
          rateBytes: rate,
          outputBits: macLen,
          functionName: _bytesToBits(Uint8List.fromList(utf8.encode('KMAC'))),
          customization: _bytesToBits(s),
        );
        final want = isMvt
            ? _hex(t['mac'] as String)
            : _hex(expected[t['tcId']]!['mac'] as String);
        _record(
          directory,
          'tgId=${group['tgId']} ${isMvt ? 'MVT' : 'AFT'} tcId=${t['tcId']}',
          _outputMatches(got, want, macLen),
          'keyLen=${t['keyLen']} msgLen=${t['msgLen']} macLen=$macLen '
              'xof=$xof testPassed=${expected[t['tcId']]!['testPassed']}',
        );
      }
    }
  }
}

void _parallelHash() {
  for (final (directory, rate, is128) in <(String, int, bool)>[
    ('ParallelHash-128-1.0', 168, true),
    ('ParallelHash-256-1.0', 136, false),
  ]) {
    final prompt = _load('$directory/prompt.json');
    final results = _load('$directory/expectedResults.json');
    final promptGroups = _groups(prompt);
    final resultGroups = _groups(results);
    for (var i = 0; i < promptGroups.length; i++) {
      final group = promptGroups[i];
      final xof = group['xof'] as bool;
      final expected = {for (final t in _tests(resultGroups[i])) t['tcId']: t};
      for (final t in _tests(group)) {
        if (t['outLen'] == null) continue;
        final messageBits = _fieldBits(t['msg'] as String, t['len'] as int);
        final blockSize = t['blockSize'] as int;
        final outLen = t['outLen'] as int;
        final s = _customization(group, t);
        final innerBits = is128 ? 256 : 512;
        final blocks = messageBits.isEmpty
            ? 0
            : (messageBits.length + 8 * blockSize - 1) ~/ (8 * blockSize);
        final z = <int>[..._leftEncodeBits(blockSize)];
        for (var b = 0; b < blocks; b++) {
          final start = b * 8 * blockSize;
          final end = start + 8 * blockSize < messageBits.length
              ? start + 8 * blockSize
              : messageBits.length;
          z.addAll(
            _bytesToBits(
              _cshakeBits(
                messageBits: messageBits.sublist(start, end),
                rateBytes: rate,
                outputBits: innerBits,
              ),
            ),
          );
        }
        z.addAll(_rightEncodeBits(blocks));
        z.addAll(_rightEncodeBits(xof ? 0 : outLen));
        final got = _cshakeBits(
          messageBits: z,
          rateBytes: rate,
          outputBits: outLen,
          functionName: _bytesToBits(
            Uint8List.fromList(utf8.encode('ParallelHash')),
          ),
          customization: _bytesToBits(s),
        );
        final want = _hex(expected[t['tcId']]!['md'] as String);
        _record(
          directory,
          'tgId=${group['tgId']} tcId=${t['tcId']}',
          _outputMatches(got, want, outLen),
          'len=${t['len']} blockSize=$blockSize outLen=$outLen xof=$xof',
        );
      }
    }
  }
}
