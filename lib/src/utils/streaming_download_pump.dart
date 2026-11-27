import 'dart:async';
import 'dart:typed_data';

import '../rust/api/client.dart';
import 's3nomi_error_formatter.dart';

/// Pumps authenticated 8 MiB plaintext chunks from [download] into [onChunk],
/// guaranteeing immediate zero-fill scrubbing of both the Rust-returned buffer
/// and the isolated [Uint8List] copy passed to [onChunk] across normal
/// completion, cancellation ([shouldAbort]), and sink write errors.
///
/// Returns the total number of plaintext bytes written across all chunks.
Future<int> pumpStreamingDownloadToSink({
  required S3NomiSession session,
  required StreamingDownloadSession download,
  required FutureOr<void> Function(int chunkIndex, Uint8List chunkBytes)
  onChunk,
  bool Function()? shouldAbort,
}) async {
  var totalWrittenBytes = 0;
  var chunkIndex = 0;
  while (true) {
    if (shouldAbort != null && shouldAbort()) {
      throw const TransferCancelledException();
    }
    final chunk = await session.readNextStreamingDownloadChunk(
      download: download,
    );
    if (chunk == null) {
      break;
    }
    final bytes = Uint8List.fromList(chunk);
    chunk.fillRange(0, chunk.length, 0);
    try {
      if (shouldAbort != null && shouldAbort()) {
        throw const TransferCancelledException();
      }
      await onChunk(chunkIndex, bytes);
      totalWrittenBytes += bytes.length;
      chunkIndex++;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }
  return totalWrittenBytes;
}
