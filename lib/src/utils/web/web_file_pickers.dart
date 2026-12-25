import 'dart:async';
import 'dart:js_interop';
import 'dart:typed_data';

import '../../models/web_transfer_models.dart';
import '../s3nomi_ffi_validators.dart';
import '../web_runtime_config.dart';
import 'fsa_dom_types.dart';
import 'web_stream_downloads.dart';

Stream<List<int>> openJsBlobSliceStream(
  DomBlob jsBlobOrFile, [
  int? start,
  int? end,
]) {
  return Stream<List<int>>.fromFuture(() async {
    final fileSize = jsBlobOrFile.sizeBytes;
    final sliceStart = (start ?? 0).clamp(0, fileSize);
    final sliceEnd = (end ?? fileSize).clamp(sliceStart, fileSize);
    if (sliceEnd <= sliceStart) {
      return Uint8List(0);
    }
    final sliced = jsBlobOrFile.slice(sliceStart, sliceEnd);
    final ab = await sliced.arrayBuffer().toDart;
    return ab.toDart.asUint8List();
  }());
}

Future<void> _enumerateJsDirectoryHandleForUpload(
  FileSystemDirectoryHandle dirHandle,
  String relPrefix,
  List<WebUploadFileSliceSource> outFiles,
  List<String> outEmptyDirs,
) async {
  final iterator = dirHandle.entries();
  int childCount = 0;
  while (true) {
    final step = await iterator.next().toDart;
    final done = step.done?.toDart ?? true;
    if (done) break;
    final pair = step.value?.toDart;
    if (pair == null || pair.length < 2) continue;
    final rawNameAny = pair[0];
    final rawHandleAny = pair[1];
    if (rawNameAny == null ||
        !rawNameAny.isA<JSString>() ||
        rawHandleAny == null ||
        !rawHandleAny.isA<JSObject>()) {
      continue;
    }
    final entryName = (rawNameAny as JSString).toDart.trim();
    if (entryName.isEmpty || entryName == '.' || entryName == '..') continue;
    final entryHandle = rawHandleAny as FileSystemHandle;
    final kind = entryHandle.kind?.toDart ?? '';
    final childRel = relPrefix.isEmpty ? entryName : '$relPrefix/$entryName';
    childCount++;
    if (kind == 'directory') {
      await _enumerateJsDirectoryHandleForUpload(
        rawHandleAny as FileSystemDirectoryHandle,
        childRel,
        outFiles,
        outEmptyDirs,
      );
    } else if (kind == 'file') {
      final fileHandle = rawHandleAny as FileSystemFileHandle;
      final jsFile = await fileHandle.getFile().toDart;
      final size = jsFile.sizeBytes;
      outFiles.add(
        WebUploadFileSliceSource(
          relPath: childRel,
          sizeBytes: size,
          getLength: () async => size,
          openRead: ([int? s, int? e]) => openJsBlobSliceStream(jsFile, s, e),
        ),
      );
    }
  }
  if (childCount == 0 && relPrefix.isNotEmpty) {
    outEmptyDirs.add('$relPrefix/');
  }
}

Future<T?> _pickViaHtmlInputElement<T>({
  required void Function(DomHtmlInputElement input) configureInput,
  required T? Function(DomFileList fileList) extractSelection,
}) {
  final doc = jsDocument;
  if (doc == null) return Future<T?>.value(null);
  final input = doc.createElement('input') as DomHtmlInputElement;
  input.type = 'file';
  input.style?.display = 'none';
  configureInput(input);
  final body = doc.body;
  body?.appendChild(input);

  final completer = Completer<T?>();
  late final JSFunction onChangeJs;
  late final JSFunction onCancelJs;
  late final JSFunction onWindowFocusJs;
  Timer? focusTimer;
  bool cleanedUp = false;

  void cleanupInput() {
    if (cleanedUp) return;
    cleanedUp = true;
    focusTimer?.cancel();
    focusTimer = null;
    try {
      input.removeEventListener('change', onChangeJs);
    } catch (_) {}
    try {
      input.removeEventListener('cancel', onCancelJs);
    } catch (_) {}
    try {
      jsWindowRemoveEventListener('focus', onWindowFocusJs);
    } catch (_) {}
    try {
      body?.removeChild(input);
    } catch (_) {}
  }

  T? readSelection() {
    final fileList = input.files;
    if (fileList == null || fileList.length <= 0) {
      return null;
    }
    return extractSelection(fileList);
  }

  onChangeJs = ((JSAny? _) {
    if (completer.isCompleted) return;
    try {
      completer.complete(readSelection());
    } catch (e, st) {
      completer.completeError(e, st);
    } finally {
      cleanupInput();
    }
  }).toJS;

  onCancelJs = ((JSAny? _) {
    if (!completer.isCompleted) {
      cleanupInput();
      completer.complete(null);
    }
  }).toJS;

  onWindowFocusJs = ((JSAny? _) {
    // Older Safari/WebKit versions return focus to `window` slightly before `change`
    // fires or without emitting `cancel`; wait 500ms before treating empty `files` as cancel.
    focusTimer?.cancel();
    focusTimer = Timer(const Duration(milliseconds: 500), () {
      if (completer.isCompleted) return;
      try {
        completer.complete(readSelection());
      } catch (_) {
        completer.complete(null);
      } finally {
        cleanupInput();
      }
    });
  }).toJS;

  input.addEventListener('change', onChangeJs);
  input.addEventListener('cancel', onCancelJs);
  jsWindowAddEventListener('focus', onWindowFocusJs);

  try {
    input.click();
  } catch (e, st) {
    cleanupInput();
    completer.completeError(e, st);
  }
  return completer.future;
}

/// Picks one or more files on Web without preloading file contents into RAM (`FileReader`
/// `withData: true` in `file_picker_web` eagerly buffers `<= 2 GiB` files and leaks unrevoked
/// `blob:` URLs). Uses `window.showOpenFilePicker` when interactively available, falling back
/// seamlessly to `<input type="file">` over lazy `Blob.slice` streams (`29.23`, `29.66`).
Future<List<WebUploadFileSliceSource>?> pickFilesForUploadOnWeb({
  required bool allowMultiple,
}) async {
  if (canUseInteractiveFileSystemAccess(
    jsShowOpenFilePickerProp,
    hasDebugDownloadObserver: debugWebDownloadObserver != null,
  )) {
    try {
      final handles = (await jsShowOpenFilePicker(
        OpenFilePickerOptions(multiple: allowMultiple),
      ).toDart).toDart;
      final out = <WebUploadFileSliceSource>[];
      for (int i = 0; i < handles.length; i++) {
        final item = handles[i];
        if (item == null || !item.isA<JSObject>()) continue;
        final handle = item as FileSystemFileHandle;
        final jsFile = await handle.getFile().toDart;
        final rawName = jsFile.name?.toDart ?? '';
        final fileName = rawName.isNotEmpty ? rawName : 'file_$i';
        final size = jsFile.sizeBytes;
        out.add(
          WebUploadFileSliceSource(
            relPath: fileName,
            sizeBytes: size,
            getLength: () async => size,
            openRead: ([int? s, int? e]) => openJsBlobSliceStream(jsFile, s, e),
          ),
        );
      }
      return out.isEmpty ? null : out;
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
    }
  }

  // Universal fallback for Safari / Mobile Safari / Firefox / WebDriver: `<input type="file">`
  return _pickViaHtmlInputElement<List<WebUploadFileSliceSource>>(
    configureInput: (input) {
      input.multiple = allowMultiple;
    },
    extractSelection: (fileList) {
      final len = fileList.length;
      final limit = allowMultiple ? len : 1;
      final out = <WebUploadFileSliceSource>[];
      for (int i = 0; i < limit; i++) {
        final jsFile = fileList.item(i);
        if (jsFile == null) continue;
        final rawName = jsFile.name?.toDart ?? '';
        final fileName = rawName.isNotEmpty ? rawName : 'file_$i';
        final size = jsFile.sizeBytes;
        out.add(
          WebUploadFileSliceSource(
            relPath: fileName,
            sizeBytes: size,
            getLength: () async => size,
            openRead: ([int? s, int? e]) => openJsBlobSliceStream(jsFile, s, e),
          ),
        );
      }
      return out.isEmpty ? null : out;
    },
  );
}

/// Picks a directory for recursive streaming upload on Web (`window.showDirectoryPicker`
/// on Chromium, falling back to `<input type="file" webkitdirectory multiple>` on Safari /
/// Mobile Safari / Firefox where `FilePicker.getDirectoryPath()` throws `UnimplementedError`).
Future<WebPickedDirectoryForUpload?> pickDirectoryForUploadOnWeb() async {
  if (canUseInteractiveFileSystemAccess(
    jsShowDirectoryPickerProp,
    hasDebugDownloadObserver: debugWebDownloadObserver != null,
  )) {
    try {
      final dirHandle = await jsShowDirectoryPicker(
        DirectoryPickerOptions(mode: 'read'),
      ).toDart;
      final rawName = dirHandle.name?.toDart ?? 'folder';
      final folderName = s3SanitizeLocalSegment(rawName, fallback: 'folder');
      final files = <WebUploadFileSliceSource>[];
      final emptyDirs = <String>[];
      await _enumerateJsDirectoryHandleForUpload(
        dirHandle,
        '',
        files,
        emptyDirs,
      );
      files.sort((a, b) => a.relPath.compareTo(b.relPath));
      emptyDirs.sort();
      return WebPickedDirectoryForUpload(
        folderName: folderName,
        files: files,
        emptyDirs: emptyDirs,
      );
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
    }
  }

  // Fallback for Safari / Mobile Safari / Firefox: `<input type="file" webkitdirectory multiple>`
  return _pickViaHtmlInputElement<WebPickedDirectoryForUpload>(
    configureInput: (input) {
      input.multiple = true;
      input.webkitdirectory = true;
      input.setAttribute('webkitdirectory', '');
    },
    extractSelection: (fileList) {
      final len = fileList.length;
      String rootFolderName = 'folder';
      bool capturedRoot = false;
      final files = <WebUploadFileSliceSource>[];
      for (int i = 0; i < len; i++) {
        final jsFile = fileList.item(i);
        if (jsFile == null) continue;
        final webkitRel = jsFile.webkitRelativePath?.toDart ?? '';
        final fallbackName = jsFile.name?.toDart ?? 'file_$i';
        final segs = (webkitRel.isNotEmpty ? webkitRel : fallbackName)
            .replaceAll(r'\', '/')
            .split('/')
            .where((s) => s.isNotEmpty && s != '.' && s != '..')
            .toList();
        if (segs.isEmpty) continue;
        String relInsideFolder;
        if (segs.length >= 2) {
          if (!capturedRoot) {
            rootFolderName = s3SanitizeLocalSegment(
              segs.first,
              fallback: 'folder',
            );
            capturedRoot = true;
          }
          relInsideFolder = segs.sublist(1).join('/');
        } else {
          relInsideFolder = segs.first;
        }
        final size = jsFile.sizeBytes;
        files.add(
          WebUploadFileSliceSource(
            relPath: relInsideFolder,
            sizeBytes: size,
            getLength: () async => size,
            openRead: ([int? s, int? e]) => openJsBlobSliceStream(jsFile, s, e),
          ),
        );
      }
      if (files.isEmpty) return null;
      files.sort((a, b) => a.relPath.compareTo(b.relPath));
      return WebPickedDirectoryForUpload(
        folderName: rootFolderName,
        files: files,
        emptyDirs: const <String>[],
      );
    },
  );
}

List<DetectedLocalOobRecoveryFile> scanLocalOobRecoveryFiles(
  List<String> searchDirs, {
  List<String> extraFilePaths = const <String>[],
  bool? isFlutterTestOverride,
}) => const <DetectedLocalOobRecoveryFile>[];

Future<List<DetectedLocalOobRecoveryFile>> scanLocalOobRecoveryFilesAsync(
  List<String> searchDirs, {
  List<String> extraFilePaths = const <String>[],
  bool? isFlutterTestOverride,
}) => Future<List<DetectedLocalOobRecoveryFile>>.value(
  const <DetectedLocalOobRecoveryFile>[],
);

String? resolveDefaultLocalSealedProfilePath() => null;
