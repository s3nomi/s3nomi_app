import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

Future<String?> debugVerifyWebFileSystemAccessMocks(
  S3NomiSession session,
) async {
  final prevSavePicker = globalContext.getProperty<JSAny?>(
    'showSaveFilePicker'.toJS,
  );
  final prevDirPicker = globalContext.getProperty<JSAny?>(
    'showDirectoryPicker'.toJS,
  );
  final prevOpenPicker = globalContext.getProperty<JSAny?>(
    'showOpenFilePicker'.toJS,
  );
  final prevAllow = globalContext.getProperty<JSAny?>(
    '__s3nomiAllowPickerInWebDriver'.toJS,
  );

  try {
    globalContext.setProperty('__s3nomiAllowPickerInWebDriver'.toJS, true.toJS);

    // 1. Verify 29.17: showSaveFilePicker AbortError returns null BEFORE fetching Chunk 0
    final domExCtor = globalContext.getProperty<JSFunction>(
      'DOMException'.toJS,
    );
    globalContext.setProperty(
      'showSaveFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSObject>.error(
          domExCtor.callAsConstructor<JSObject>(
            'The user aborted a request.'.toJS,
            'AbortError'.toJS,
          ),
        ).toJS;
      }).toJS,
    );
    final cancelResult = await streamDownloadObjectOnWeb(
      session: session,
      key: 'non_existent_key_must_not_be_fetched_on_cancel.bin',
      targetPathOrName: 'cancel_test.bin',
      allowFilePicker: true,
    );
    if (cancelResult != null) {
      return 'Expected null on showSaveFilePicker AbortError, got $cancelResult';
    }

    // 2. Verify 29.3 #4: showDirectoryPicker nested hierarchy, conflict detection & streaming writes
    final writtenFiles = <String, BytesBuilder>{};
    final createdDirs = <String>{};

    JSObject makeFakeDirHandle(String dirPath, String name) {
      final dirObj = JSObject();
      dirObj.setProperty('kind'.toJS, 'directory'.toJS);
      dirObj.setProperty('name'.toJS, name.toJS);
      dirObj.setProperty(
        'getDirectoryHandle'.toJS,
        ((JSString childNameJs, [JSObject? opts]) {
          final childName = childNameJs.toDart;
          final create =
              opts?.getProperty<JSBoolean?>('create'.toJS)?.toDart ?? false;
          final childPath = dirPath.isEmpty ? childName : '$dirPath/$childName';
          if (!createdDirs.contains(childPath)) {
            if (!create) {
              return Future<JSObject>.error(
                domExCtor.callAsConstructor<JSObject>(
                  'Directory not found'.toJS,
                  'NotFoundError'.toJS,
                ),
              ).toJS;
            }
            createdDirs.add(childPath);
          }
          return Future<JSObject>.value(makeFakeDirHandle(childPath, childName))
              .toJS;
        }).toJS,
      );
      dirObj.setProperty(
        'getFileHandle'.toJS,
        ((JSString fileNameJs, [JSObject? opts]) {
          final fName = fileNameJs.toDart;
          final create =
              opts?.getProperty<JSBoolean?>('create'.toJS)?.toDart ?? false;
          final filePath = dirPath.isEmpty ? fName : '$dirPath/$fName';
          if (!writtenFiles.containsKey(filePath) && !create) {
            return Future<JSObject>.error(
              domExCtor.callAsConstructor<JSObject>(
                'File not found'.toJS,
                'NotFoundError'.toJS,
              ),
            ).toJS;
          }
          final fileHandle = JSObject();
          fileHandle.setProperty('kind'.toJS, 'file'.toJS);
          fileHandle.setProperty('name'.toJS, fName.toJS);
          fileHandle.setProperty(
            'createWritable'.toJS,
            (([JSAny? _]) {
              final staging = BytesBuilder(copy: false);
              final writable = JSObject();
              writable.setProperty(
                'write'.toJS,
                ((JSUint8Array chunk) {
                  staging.add(Uint8List.fromList(chunk.toDart));
                  return Future<JSAny?>.value(null).toJS;
                }).toJS,
              );
              writable.setProperty(
                'close'.toJS,
                (() {
                  writtenFiles[filePath] = staging;
                  return Future<JSAny?>.value(null).toJS;
                }).toJS,
              );
              writable.setProperty(
                'abort'.toJS,
                (([JSAny? _]) => Future<JSAny?>.value(null).toJS).toJS,
              );
              return Future<JSObject>.value(writable).toJS;
            }).toJS,
          );
          return Future<JSObject>.value(fileHandle).toJS;
        }).toJS,
      );
      return dirObj;
    }

    // Seed an existing file to verify conflict prompt firing
    createdDirs.add('web_zip_bundle');
    writtenFiles['web_zip_bundle/alpha.txt'] = BytesBuilder()
      ..add('stale'.codeUnits);

    globalContext.setProperty(
      'showDirectoryPicker'.toJS,
      (([JSAny? _]) {
        return Future<JSObject>.value(makeFakeDirHandle('', 'MockWorkspace'))
            .toJS;
      }).toJS,
    );

    int seenConflicts = 0;
    final fsaOutcome = await downloadFolderOnWeb(
      session: session,
      folderDirName: 'web_zip_bundle',
      files: const <WebFolderFileEntry>[
        WebFolderFileEntry(
          key: 'web_zip_bundle/alpha.txt',
          relPath: 'alpha.txt',
          expectedSizeBytes: 24,
        ),
        WebFolderFileEntry(
          key: 'web_zip_bundle/sub/beta.txt',
          relPath: 'sub/beta.txt',
          expectedSizeBytes: 21,
        ),
      ],
      emptySubdirs: const <String>['empty_sub/'],
      maxWorkers: 2,
      confirmOverwrite: (count, _) async {
        seenConflicts = count;
        return true;
      },
      onProgress: (_, _, _) {},
      shouldAbort: () => false,
    );

    if (fsaOutcome == null || fsaOutcome.usedZipArchive) {
      return 'Expected File System Access directory outcome, got $fsaOutcome';
    }
    if (fsaOutcome.failedFiles != 0 || fsaOutcome.downloadedFiles != 2) {
      return 'FSA worker failed (${fsaOutcome.failedFiles} failed, ${fsaOutcome.downloadedFiles} ok): ${fsaOutcome.lastError}';
    }
    if (seenConflicts != 1) {
      return 'Expected 1 conflict for existing alpha.txt, got $seenConflicts';
    }
    if (!createdDirs.contains('web_zip_bundle/empty_sub')) {
      return 'Expected empty subdirectory web_zip_bundle/empty_sub to be created';
    }
    final alphaStr = utf8.decode(
      writtenFiles['web_zip_bundle/alpha.txt']?.toBytes() ?? const <int>[],
    );
    final betaStr = utf8.decode(
      writtenFiles['web_zip_bundle/sub/beta.txt']?.toBytes() ?? const <int>[],
    );
    if (alphaStr != 'Alpha nested file on Web' ||
        betaStr != 'Deep beta file on Web') {
      return 'Decoded FSA file mismatch: alpha="$alphaStr", beta="$betaStr"';
    }

    // 3. Verify 29.23 / 29.66: showOpenFilePicker AbortError -> null & zero-preload Blob.slice file picking
    globalContext.setProperty(
      'showOpenFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSArray<JSAny?>>.error(
          domExCtor.callAsConstructor<JSObject>(
            'The user aborted a request.'.toJS,
            'AbortError'.toJS,
          ),
        ).toJS;
      }).toJS,
    );
    final openCancel = await pickFilesForUploadOnWeb(allowMultiple: false);
    if (openCancel != null) {
      return 'Expected null on showOpenFilePicker AbortError, got $openCancel';
    }

    final blobCtor = globalContext.getProperty<JSFunction>('Blob'.toJS);
    final sampleBytes = Uint8List.fromList(
      utf8.encode('Zero-preload Payload Studio Web file'),
    );
    final fakeBlob = blobCtor.callAsConstructor<JSObject>(
      <JSAny?>[sampleBytes.toJS].toJS,
    );
    fakeBlob.setProperty('name'.toJS, 'studio_web.txt'.toJS);
    final fakeHandle = JSObject()
      ..setProperty('kind'.toJS, 'file'.toJS)
      ..setProperty('name'.toJS, 'studio_web.txt'.toJS)
      ..setProperty(
        'getFile'.toJS,
        (() => Future<JSObject>.value(fakeBlob).toJS).toJS,
      );
    globalContext.setProperty(
      'showOpenFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSArray<JSAny?>>.value(<JSAny?>[fakeHandle].toJS).toJS;
      }).toJS,
    );
    final pickedWeb = await pickFilesForUploadOnWeb(allowMultiple: false);
    if (pickedWeb == null ||
        pickedWeb.length != 1 ||
        pickedWeb.single.relPath != 'studio_web.txt' ||
        pickedWeb.single.sizeBytes != sampleBytes.length) {
      return 'Unexpected pickFilesForUploadOnWeb metadata: $pickedWeb';
    }
    final slicedOut = BytesBuilder(copy: false);
    await for (final chunk in pickedWeb.single.openRead(0, 12)) {
      slicedOut.add(chunk);
    }
    if (utf8.decode(slicedOut.takeBytes()) != 'Zero-preload') {
      return 'pickFilesForUploadOnWeb Blob.slice returned unexpected bytes';
    }

    // 4. Verify 30.19: `<input type="file" webkitdirectory>` fallback resolves null
    // via the 500ms `window.focus` cancel handler and cleans up DOM/event listeners
    // when `showDirectoryPicker` is blocked (`SecurityError`) or absent.
    final doc = globalContext.getProperty<JSObject?>('document'.toJS);
    final body = doc?.getProperty<JSObject?>('body'.toJS);
    if (doc == null || body == null) {
      return 'Expected document.body for Stage 4 webkitdirectory fallback verification';
    }
    final objectProto = globalContext
        .getProperty<JSObject>('Object'.toJS)
        .getProperty<JSObject>('prototype'.toJS);
    final hasOwnPropFn = objectProto.getProperty<JSFunction>(
      'hasOwnProperty'.toJS,
    );
    final reflectObj = globalContext.getProperty<JSObject>('Reflect'.toJS);

    bool hasOwn(JSObject target, String prop) => hasOwnPropFn
        .callMethod<JSBoolean>('call'.toJS, target, prop.toJS)
        .toDart;

    void restoreProp(
      JSObject target,
      String prop,
      bool hadOwn,
      JSAny? prevVal,
    ) {
      if (hadOwn) {
        target.setProperty(prop.toJS, prevVal);
      } else {
        reflectObj.callMethod<JSBoolean>(
          'deleteProperty'.toJS,
          target,
          prop.toJS,
        );
      }
    }

    final hadOwnCreateEl = hasOwn(doc, 'createElement');
    final origCreateEl = doc.getProperty<JSFunction>('createElement'.toJS);
    final hadOwnWinAdd = hasOwn(globalContext, 'addEventListener');
    final origWinAdd = globalContext.getProperty<JSFunction>(
      'addEventListener'.toJS,
    );
    final hadOwnWinRemove = hasOwn(globalContext, 'removeEventListener');
    final origWinRemove = globalContext.getProperty<JSFunction>(
      'removeEventListener'.toJS,
    );

    JSObject? capturedInput;
    int inputChangeListeners = 0;
    int inputCancelListeners = 0;
    int windowFocusListeners = 0;
    int inputClickCount = 0;

    try {
      doc.setProperty(
        'createElement'.toJS,
        ((JSString tagJs) {
          final el = origCreateEl.callAsFunction(doc, tagJs)! as JSObject;
          if (tagJs.toDart.toLowerCase() == 'input') {
            capturedInput = el;
            final origElAdd = el.getProperty<JSFunction>(
              'addEventListener'.toJS,
            );
            final origElRemove = el.getProperty<JSFunction>(
              'removeEventListener'.toJS,
            );
            el.setProperty(
              'addEventListener'.toJS,
              ((JSString typeJs, JSFunction listener, [JSAny? opts]) {
                final t = typeJs.toDart;
                if (t == 'change') inputChangeListeners++;
                if (t == 'cancel') inputCancelListeners++;
                return opts != null
                    ? origElAdd.callAsFunction(el, typeJs, listener, opts)
                    : origElAdd.callAsFunction(el, typeJs, listener);
              }).toJS,
            );
            el.setProperty(
              'removeEventListener'.toJS,
              ((JSString typeJs, JSFunction listener, [JSAny? opts]) {
                final t = typeJs.toDart;
                if (t == 'change') inputChangeListeners--;
                if (t == 'cancel') inputCancelListeners--;
                return opts != null
                    ? origElRemove.callAsFunction(el, typeJs, listener, opts)
                    : origElRemove.callAsFunction(el, typeJs, listener);
              }).toJS,
            );
            el.setProperty(
              'click'.toJS,
              (() {
                inputClickCount++;
              }).toJS,
            );
          }
          return el;
        }).toJS,
      );

      globalContext.setProperty(
        'addEventListener'.toJS,
        ((JSString typeJs, JSFunction listener, [JSAny? opts]) {
          if (typeJs.toDart == 'focus') windowFocusListeners++;
          return opts != null
              ? origWinAdd.callAsFunction(globalContext, typeJs, listener, opts)
              : origWinAdd.callAsFunction(globalContext, typeJs, listener);
        }).toJS,
      );

      globalContext.setProperty(
        'removeEventListener'.toJS,
        ((JSString typeJs, JSFunction listener, [JSAny? opts]) {
          if (typeJs.toDart == 'focus') windowFocusListeners--;
          return opts != null
              ? origWinRemove.callAsFunction(
                  globalContext,
                  typeJs,
                  listener,
                  opts,
                )
              : origWinRemove.callAsFunction(globalContext, typeJs, listener);
        }).toJS,
      );

      final eventCtor = globalContext.getProperty<JSFunction>('Event'.toJS);

      // 4a. Blocked `showDirectoryPicker` (`SecurityError`) -> `<input webkitdirectory>` + `cancel` cleanup
      globalContext.setProperty(
        'showDirectoryPicker'.toJS,
        (([JSAny? _]) {
          return Future<JSObject>.error(
            domExCtor.callAsConstructor<JSObject>(
              'Directory picker blocked by policy'.toJS,
              'SecurityError'.toJS,
            ),
          ).toJS;
        }).toJS,
      );

      final pendingBlockedFallback = pickDirectoryForUploadOnWeb();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      final input4a = capturedInput;
      if (input4a == null || inputClickCount != 1) {
        return 'Expected <input webkitdirectory> creation on SecurityError, clicked=$inputClickCount';
      }
      final hasWebkitDir4a =
          input4a
              .callMethod<JSBoolean>(
                'hasAttribute'.toJS,
                'webkitdirectory'.toJS,
              )
              .toDart &&
          (input4a.getProperty<JSBoolean?>('multiple'.toJS)?.toDart ?? false);
      if (!hasWebkitDir4a) {
        return 'Expected webkitdirectory and multiple attributes on fallback input';
      }
      if (!body.callMethod<JSBoolean>('contains'.toJS, input4a).toDart) {
        return 'Expected fallback input to be attached to document.body while active';
      }
      if (inputChangeListeners != 1 ||
          inputCancelListeners != 1 ||
          windowFocusListeners != 1) {
        return 'Expected active listeners (1,1,1) before cancel, got ($inputChangeListeners,$inputCancelListeners,$windowFocusListeners)';
      }

      input4a.callMethod<JSBoolean>(
        'dispatchEvent'.toJS,
        eventCtor.callAsConstructor<JSObject>('cancel'.toJS),
      );
      final blockedCancelResult = await pendingBlockedFallback;
      if (blockedCancelResult != null) {
        return 'Expected null on webkitdirectory cancel event, got $blockedCancelResult';
      }
      if (body.callMethod<JSBoolean>('contains'.toJS, input4a).toDart ||
          inputChangeListeners != 0 ||
          inputCancelListeners != 0 ||
          windowFocusListeners != 0) {
        return 'Fallback input or listeners leaked after cancel: '
            'inBody=${body.callMethod<JSBoolean>('contains'.toJS, input4a).toDart}, '
            'listeners=($inputChangeListeners,$inputCancelListeners,$windowFocusListeners)';
      }

      // 4b. Absent `showDirectoryPicker` -> `<input webkitdirectory>` resolves null via 500ms `window.focus`
      capturedInput = null;
      inputClickCount = 0;
      globalContext.delete('showDirectoryPicker'.toJS);

      final pendingFocusFallback = pickDirectoryForUploadOnWeb();
      final input4b = capturedInput;
      if (input4b == null || inputClickCount != 1) {
        return 'Expected <input webkitdirectory> creation when showDirectoryPicker is absent';
      }
      if (!body.callMethod<JSBoolean>('contains'.toJS, input4b).toDart ||
          inputChangeListeners != 1 ||
          inputCancelListeners != 1 ||
          windowFocusListeners != 1) {
        return 'Expected attached input and (1,1,1) listeners before window.focus';
      }

      globalContext.callMethod<JSBoolean>(
        'dispatchEvent'.toJS,
        eventCtor.callAsConstructor<JSObject>('focus'.toJS),
      );
      final focusCancelResult = await pendingFocusFallback;
      if (focusCancelResult != null) {
        return 'Expected null from 500ms window.focus webkitdirectory cancel handler, got $focusCancelResult';
      }
      if (body.callMethod<JSBoolean>('contains'.toJS, input4b).toDart ||
          inputChangeListeners != 0 ||
          inputCancelListeners != 0 ||
          windowFocusListeners != 0) {
        return 'Fallback input or listeners leaked after 500ms window.focus cancel: '
            'inBody=${body.callMethod<JSBoolean>('contains'.toJS, input4b).toDart}, '
            'listeners=($inputChangeListeners,$inputCancelListeners,$windowFocusListeners)';
      }
    } finally {
      restoreProp(doc, 'createElement', hadOwnCreateEl, origCreateEl);
      restoreProp(globalContext, 'addEventListener', hadOwnWinAdd, origWinAdd);
      restoreProp(
        globalContext,
        'removeEventListener',
        hadOwnWinRemove,
        origWinRemove,
      );
    }

    return null;
  } finally {
    if (prevSavePicker == null) {
      globalContext.delete('showSaveFilePicker'.toJS);
    } else {
      globalContext.setProperty('showSaveFilePicker'.toJS, prevSavePicker);
    }
    if (prevDirPicker == null) {
      globalContext.delete('showDirectoryPicker'.toJS);
    } else {
      globalContext.setProperty('showDirectoryPicker'.toJS, prevDirPicker);
    }
    if (prevOpenPicker == null) {
      globalContext.delete('showOpenFilePicker'.toJS);
    } else {
      globalContext.setProperty('showOpenFilePicker'.toJS, prevOpenPicker);
    }
    if (prevAllow == null) {
      globalContext.delete('__s3nomiAllowPickerInWebDriver'.toJS);
    } else {
      globalContext.setProperty(
        '__s3nomiAllowPickerInWebDriver'.toJS,
        prevAllow,
      );
    }
  }
}
