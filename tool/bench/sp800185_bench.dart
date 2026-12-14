// ignore_for_file: avoid_print

import 'dart:convert';
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';

const String _compiledTarget = String.fromEnvironment('SP800185_BENCH_TARGET');

const int _warmupMillis = 1000;
const int _warmupMinimumRounds = 2;
const int _batchSamples = 5;
const int _minimumBatchMicros = 5000;
const int _maximumBatchIterations = 4096;

typedef _Operation = void Function();

/// Benchmarks the FIPS 202 / SP 800-185 public surface.
///
/// Each case reports one JSON line: target, function, input bytes, the median
/// microseconds per operation over five timed batches, and MiB/s. This is a
/// single-process engineering baseline, not a statistical benchmark service.
void main(List<String> arguments) {
  final target =
      _option(arguments, 'target') ??
      (_compiledTarget.isEmpty ? 'unspecified' : _compiledTarget);
  final sizes = <int>[64, 4096, 1048576];
  final key = Uint8List.fromList(
    List<int>.generate(32, (index) => (index * 7 + 1) & 0xff),
  );
  final customization = Uint8List.fromList('pqcrypto-sp800185'.codeUnits);
  final backing = Uint8List.fromList(
    List<int>.generate(1048576, (index) => (index * 131 + 7) & 0xff),
  );

  for (final size in sizes) {
    final message = Uint8List.sublistView(backing, 0, size);
    _bench(target, 'SHA3-256', size, () => sha3256(message));
    _bench(target, 'SHAKE256', size, () => shake256(message, 32));
    _bench(
      target,
      'KMAC256',
      size,
      () => Kmac256.mac(
        key,
        message,
        outputLength: 32,
        customization: customization,
      ),
    );
    _bench(
      target,
      'TupleHash256',
      size,
      () => TupleHash256.hash(
        <Uint8List>[message, customization],
        outputLength: 32,
        customization: customization,
      ),
    );
    _bench(
      target,
      'ParallelHash256',
      size,
      () => ParallelHash256.hash(
        message,
        blockSize: 1024,
        outputLength: 32,
        customization: customization,
      ),
    );
  }
}

void _bench(String target, String function, int size, _Operation operation) {
  final warmupWatch = Stopwatch()..start();
  var warmupRounds = 0;
  while (warmupRounds < _warmupMinimumRounds ||
      warmupWatch.elapsedMilliseconds < _warmupMillis) {
    operation();
    warmupRounds++;
  }

  var batch = 1;
  while (true) {
    final watch = Stopwatch()..start();
    for (var i = 0; i < batch; i++) {
      operation();
    }
    watch.stop();
    if (watch.elapsedMicroseconds >= _minimumBatchMicros ||
        batch >= _maximumBatchIterations) {
      break;
    }
    batch *= 2;
  }

  final samples = <double>[];
  for (var sample = 0; sample < _batchSamples; sample++) {
    final watch = Stopwatch()..start();
    for (var i = 0; i < batch; i++) {
      operation();
    }
    watch.stop();
    samples.add(watch.elapsedMicroseconds / batch);
  }
  samples.sort();
  final medianMicros = samples[samples.length ~/ 2];
  final mebibytesPerSecond = size == 0
      ? 0
      : (size / (medianMicros / 1000000)) / (1024 * 1024);

  print(
    jsonEncode(<String, Object>{
      'target': target,
      'function': function,
      'bytes': size,
      'batchIterations': batch,
      'medianUs': double.parse(medianMicros.toStringAsFixed(3)),
      'mibPerSecond': double.parse(mebibytesPerSecond.toStringAsFixed(2)),
    }),
  );
}

String? _option(List<String> arguments, String name) {
  final prefix = '--$name=';
  for (final argument in arguments) {
    if (argument.startsWith(prefix)) {
      return argument.substring(prefix.length);
    }
  }
  return null;
}
