import 'dart:js_interop';

import '../web_runtime_config.dart';

// Anonymous JS option literal extension types (must NOT carry `@JS()`).

extension type SaveFilePickerOptions._(JSObject _) implements JSObject {
  external factory SaveFilePickerOptions({String? suggestedName});
}

extension type DirectoryPickerOptions._(JSObject _) implements JSObject {
  external factory DirectoryPickerOptions({String? mode});
}

extension type OpenFilePickerOptions._(JSObject _) implements JSObject {
  external factory OpenFilePickerOptions({bool? multiple});
}

extension type FileSystemGetFileOptions._(JSObject _) implements JSObject {
  external factory FileSystemGetFileOptions({bool? create});
}

extension type FileSystemGetDirectoryOptions._(JSObject _) implements JSObject {
  external factory FileSystemGetDirectoryOptions({bool? create});
}

extension type BlobPropertyBag._(JSObject _) implements JSObject {
  external factory BlobPropertyBag({String? type});
}

// Async iterator bindings for `FileSystemDirectoryHandle.entries()`.

@JS()
extension type JsIteratorStep._(JSObject _) implements JSObject {
  external JSBoolean? get done;
  external JSArray<JSAny?>? get value;
}

@JS()
extension type JsAsyncIterator._(JSObject _) implements JSObject {
  external JSPromise<JsIteratorStep> next();
}

// File System Access API bindings.

@JS()
extension type FileSystemWritableFileStream._(JSObject _) implements JSObject {
  external JSPromise<JSAny?> write(JSUint8Array data);
  external JSPromise<JSAny?> close();
  external JSPromise<JSAny?> abort();
}

@JS()
extension type FileSystemHandle._(JSObject _) implements JSObject {
  external JSString? get kind;
  external JSString? get name;
}

@JS()
extension type FileSystemFileHandle._(JSObject _) implements FileSystemHandle {
  external JSPromise<DomFile> getFile();
  external JSPromise<FileSystemWritableFileStream> createWritable();

  @JS('remove')
  external JSAny? get removeProp;

  @JS('remove')
  external JSPromise<JSAny?> remove();
}

@JS()
extension type FileSystemDirectoryHandle._(JSObject _)
    implements FileSystemHandle {
  external JSPromise<FileSystemDirectoryHandle> getDirectoryHandle(
    String name, [
    FileSystemGetDirectoryOptions? options,
  ]);
  external JSPromise<FileSystemFileHandle> getFileHandle(
    String name, [
    FileSystemGetFileOptions? options,
  ]);
  external JSPromise<JSAny?> removeEntry(String name);
  external JsAsyncIterator entries();
}

// Typed minimal DOM & File API bindings.

@JS('Blob')
extension type DomBlob._(JSObject _) implements JSObject {
  external factory DomBlob([
    JSArray<JSAny?>? blobParts,
    BlobPropertyBag? options,
  ]);

  @JS('size')
  external JSNumber get jsSize;

  int get sizeBytes => jsSize.toDartDouble.toInt();

  external DomBlob slice([int? start, int? end]);
  external JSPromise<JSArrayBuffer> arrayBuffer();
}

@JS()
extension type DomFile._(JSObject _) implements DomBlob {
  external JSString? get name;
  external JSString? get webkitRelativePath;
}

@JS()
extension type DomFileList._(JSObject _) implements JSObject {
  @JS('length')
  external JSNumber? get jsLength;

  int get length => jsLength?.toDartDouble.toInt() ?? 0;

  external DomFile? item(int index);
}

@JS()
extension type DomCssStyleDeclaration._(JSObject _) implements JSObject {
  external set display(String value);
}

@JS()
extension type DomHtmlElement._(JSObject _) implements JSObject {
  external void setAttribute(String name, String value);
  external JSAny? appendChild(JSObject child);
  external JSAny? removeChild(JSObject child);
}

@JS()
extension type DomHtmlAnchorElement._(JSObject _) implements DomHtmlElement {
  external set href(String value);
  external set download(String value);
  external void click();
}

@JS()
extension type DomHtmlInputElement._(JSObject _) implements DomHtmlElement {
  external set type(String value);
  external set multiple(bool value);
  external set webkitdirectory(bool value);
  external void setAttribute(String name, String value);
  external DomCssStyleDeclaration? get style;
  external DomFileList? get files;
  external void addEventListener(String type, JSFunction listener);
  external void removeEventListener(String type, JSFunction listener);
  external void click();
}

@JS()
extension type DomDocument._(JSObject _) implements JSObject {
  external DomHtmlElement? get documentElement;
  external DomHtmlElement? get body;
  external JSObject createElement(String tagName);
}

@JS()
extension type DomUrlNamespace._(JSObject _) implements JSObject {
  external String createObjectURL(DomBlob blob);
  external void revokeObjectURL(String url);
}

@JS()
extension type DomNavigator._(JSObject _) implements JSObject {
  external JSString? get userAgent;
  external JSAny? get hardwareConcurrency;
  external JSAny? get deviceMemory;
  external JSAny? get maxTouchPoints;
  external JSAny? get webdriver;
}

@JS()
extension type DomErrorLike._(JSObject _) implements JSObject {
  external JSString? get name;
  external JSString? get message;
}

// Global `window` / `globalThis` bindings.

@JS('globalThis')
external JSObject get jsGlobalThis;

@JS('Reflect.deleteProperty')
external bool jsDeleteGlobalProperty(JSObject target, JSString key);

@JS('__s3nomiTestDownloadHook')
external set jsTestDownloadHook(JSFunction? hook);

@JS('__s3nomiAllowPickerInWebDriver')
external JSAny? get jsAllowPickerInWebDriver;

@JS('showSaveFilePicker')
external JSAny? get jsShowSaveFilePickerProp;

@JS('showSaveFilePicker')
external JSPromise<FileSystemFileHandle> jsShowSaveFilePicker([
  SaveFilePickerOptions? options,
]);

@JS('showDirectoryPicker')
external JSAny? get jsShowDirectoryPickerProp;

@JS('showDirectoryPicker')
external JSPromise<FileSystemDirectoryHandle> jsShowDirectoryPicker([
  DirectoryPickerOptions? options,
]);

@JS('showOpenFilePicker')
external JSAny? get jsShowOpenFilePickerProp;

@JS('showOpenFilePicker')
external JSPromise<JSArray<JSAny?>> jsShowOpenFilePicker([
  OpenFilePickerOptions? options,
]);

@JS('navigator')
external DomNavigator? get jsNavigator;

@JS('document')
external DomDocument? get jsDocument;

@JS('URL')
external DomUrlNamespace? get jsUrlNamespace;

@JS('addEventListener')
external void jsWindowAddEventListener(String type, JSFunction listener);

@JS('removeEventListener')
external void jsWindowRemoveEventListener(String type, JSFunction listener);

@JS('Headers')
extension type FetchHeaders._(JSObject _) implements JSObject {
  external factory FetchHeaders();
  external void append(String name, String value);
}

extension type FetchRequestInit._(JSObject _) implements JSObject {
  external factory FetchRequestInit({
    String? method,
    FetchHeaders? headers,
    bool? keepalive,
    String? mode,
  });
}

@JS('fetch')
external JSPromise<JSAny?> jsFetch(String resource, [FetchRequestInit? init]);

// Shared Web picker capability & error classification helpers.

bool isAutomatedWebDriver() {
  try {
    final allowOverride = jsAllowPickerInWebDriver;
    if (allowOverride != null &&
        allowOverride.isA<JSBoolean>() &&
        (allowOverride as JSBoolean).toDart) {
      return false;
    }
    final nav = jsNavigator;
    if (nav == null) return false;
    final wd = nav.webdriver;
    return wd != null && wd.isA<JSBoolean>() && (wd as JSBoolean).toDart;
  } catch (_) {
    return false;
  }
}

bool canUseInteractiveFileSystemAccess(
  JSAny? pickerFnProp, {
  required bool hasDebugDownloadObserver,
}) {
  if (isAutomatedWebDriver()) return false;
  final allowWithObserver = jsAllowPickerInWebDriver;
  final observerBypassed =
      allowWithObserver != null &&
      allowWithObserver.isA<JSBoolean>() &&
      (allowWithObserver as JSBoolean).toDart;
  if (hasDebugDownloadObserver && !observerBypassed) {
    return false;
  }
  return pickerFnProp != null && pickerFnProp.isA<JSFunction>();
}

WebPickerFailureKind classifyJsPickerException(Object error) {
  String? name;
  String msg = error.toString();
  try {
    final jsVal = error.jsify();
    if (jsVal != null && jsVal.isA<JSObject>()) {
      final errObj = DomErrorLike._(jsVal as JSObject);
      name = errObj.name?.toDart;
      final jsMsg = errObj.message?.toDart;
      if (jsMsg != null && jsMsg.isNotEmpty) {
        msg = jsMsg;
      }
    }
  } catch (_) {}
  return classifyWebPickerFailure(errorName: name, errorMessage: msg);
}
