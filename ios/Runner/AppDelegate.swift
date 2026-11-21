import Flutter
import Foundation
import Security
import UIKit
import UniformTypeIdentifiers

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var storageBridge: S3nomiIosStorageBridge?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "S3nomiIosStorageBridge") {
      self.storageBridge = S3nomiIosStorageBridge(registrar: registrar)
    }
  }
}

/// Native iOS storage, streaming document-export, and security-scoped directory bridge
/// exposed over `com.autonomi.s3nomi/apple_storage`.
final class S3nomiIosStorageBridge: NSObject,
  UIDocumentPickerDelegate,
  UIAdaptivePresentationControllerDelegate
{
  static let channelName = "com.autonomi.s3nomi/apple_storage"

  private struct OpenExportStream {
    let fileHandle: FileHandle
    let fileURL: URL
    let dirURL: URL
  }

  private struct SecurityScopedDir {
    let url: URL
    let hasSecurityScope: Bool
  }

  private enum PendingPickerMode {
    case exportFile(dirURL: URL, fileURL: URL, result: FlutterResult)
    case directory(result: FlutterResult)
  }

  private weak var registrar: FlutterPluginRegistrar?
  private let channel: FlutterMethodChannel
  private let ioQueue = DispatchQueue(label: "com.autonomi.s3nomi.ios_storage_io", qos: .userInitiated)

  private var nextHandleId: Int = 1
  private var openExportStreams: [Int: OpenExportStream] = [:]
  private var activeScopedDirs: [Int: SecurityScopedDir] = [:]
  private var pendingPickerMode: PendingPickerMode?

  init(registrar: FlutterPluginRegistrar) {
    self.registrar = registrar
    self.channel = FlutterMethodChannel(
      name: Self.channelName,
      binaryMessenger: registrar.messenger()
    )
    super.init()
    self.channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  deinit {
    for (_, entry) in activeScopedDirs where entry.hasSecurityScope {
      entry.url.stopAccessingSecurityScopedResource()
    }
    activeScopedDirs.removeAll()
    for (_, stream) in openExportStreams {
      try? stream.fileHandle.close()
      Self.scrubAndDeleteDirectory(stream.dirURL)
    }
    openExportStreams.removeAll()
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = (call.arguments as? [String: Any]) ?? [:]
    switch call.method {
    case "getAppDownloadsDir":
      handleGetAppDownloadsDir(result: result)
    case "openExportWriteStream":
      handleOpenExportWriteStream(args: args, result: result)
    case "writeExportStreamChunk":
      handleWriteExportStreamChunk(args: args, result: result)
    case "finishAndPresentExportStream":
      handleFinishAndPresentExportStream(args: args, result: result)
    case "abortExportWriteStream":
      handleAbortExportWriteStream(args: args, result: result)
    case "pickSecurityScopedDirectory":
      handlePickSecurityScopedDirectory(result: result)
    case "releaseSecurityScopedDirectory":
      handleReleaseSecurityScopedDirectory(args: args, result: result)
    case "scrubPickerTempFiles":
      handleScrubPickerTempFiles(result: result)
    case "keychainWrite":
      handleKeychainWrite(args: args, result: result)
    case "keychainRead":
      handleKeychainRead(args: args, result: result)
    case "keychainDelete":
      handleKeychainDelete(args: args, result: result)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private static func sanitizeFileName(_ raw: String) -> String {
    let replaced = raw
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "\\", with: "_")
      .replacingOccurrences(of: "\0", with: "_")
    if replaced.isEmpty || replaced.trimmingCharacters(in: CharacterSet(charactersIn: ".")).isEmpty {
      return "download.bin"
    }
    return replaced
  }

  private func handleGetAppDownloadsDir(result: @escaping FlutterResult) {
    ioQueue.async {
      guard let docURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
        DispatchQueue.main.async { result(nil) }
        return
      }
      let resolved = docURL.resolvingSymlinksInPath()
      try? FileManager.default.createDirectory(
        at: resolved,
        withIntermediateDirectories: true,
        attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
      )
      DispatchQueue.main.async {
        result(resolved.path)
      }
    }
  }

  private func handleOpenExportWriteStream(args: [String: Any], result: @escaping FlutterResult) {
    let rawName = (args["fileName"] as? String) ?? "download.bin"
    let safeName = Self.sanitizeFileName(rawName)

    ioQueue.async { [weak self] in
      let exportRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        .resolvingSymlinksInPath()
        .appendingPathComponent("s3nomi_export", isDirectory: true)
      let stagingDir = exportRoot.appendingPathComponent(UUID().uuidString, isDirectory: true)
      let fileURL = stagingDir.appendingPathComponent(safeName, isDirectory: false)

      do {
        try FileManager.default.createDirectory(
          at: stagingDir,
          withIntermediateDirectories: true,
          attributes: [
            .posixPermissions: 0o700,
            .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
          ]
        )
        let created = FileManager.default.createFile(
          atPath: fileURL.path,
          contents: Data(),
          attributes: [
            .posixPermissions: 0o600,
            .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
          ]
        )
        if !created {
          throw CocoaError(.fileWriteUnknown)
        }
        let handle = try FileHandle(forWritingTo: fileURL)
        DispatchQueue.main.async {
          guard let self = self else {
            try? handle.close()
            Self.scrubAndDeleteDirectory(stagingDir)
            return
          }
          let id = self.nextHandleId
          self.nextHandleId += 1
          self.openExportStreams[id] = OpenExportStream(
            fileHandle: handle,
            fileURL: fileURL,
            dirURL: stagingDir
          )
          result([
            "handleId": id,
            "fileName": safeName,
          ])
        }
      } catch {
        Self.scrubAndDeleteDirectory(stagingDir)
        DispatchQueue.main.async {
          result(
            FlutterError(
              code: "io_error",
              message: "Failed to create iOS export stream: \(error.localizedDescription)",
              details: nil
            )
          )
        }
      }
    }
  }

  private func handleWriteExportStreamChunk(args: [String: Any], result: @escaping FlutterResult) {
    guard let handleId = args["handleId"] as? Int,
          let typedBytes = args["bytes"] as? FlutterStandardTypedData,
          let stream = openExportStreams[handleId]
    else {
      result(
        FlutterError(
          code: "invalid_handle",
          message: "No open iOS export stream for handle",
          details: nil
        )
      )
      return
    }
    let chunkData = typedBytes.data
    ioQueue.async {
      do {
        try stream.fileHandle.write(contentsOf: chunkData)
        let count = chunkData.count
        DispatchQueue.main.async {
          result(count)
        }
      } catch {
        DispatchQueue.main.async {
          result(
            FlutterError(
              code: "io_error",
              message: "Failed writing iOS export chunk: \(error.localizedDescription)",
              details: nil
            )
          )
        }
      }
    }
  }

  private func handleFinishAndPresentExportStream(args: [String: Any], result: @escaping FlutterResult) {
    guard let handleId = args["handleId"] as? Int,
          let stream = openExportStreams.removeValue(forKey: handleId)
    else {
      result(
        FlutterError(
          code: "invalid_handle",
          message: "No open iOS export stream for handle",
          details: nil
        )
      )
      return
    }

    ioQueue.async { [weak self] in
      do {
        try stream.fileHandle.synchronize()
        try stream.fileHandle.close()
      } catch {
        try? stream.fileHandle.close()
        Self.scrubAndDeleteDirectory(stream.dirURL)
        DispatchQueue.main.async {
          result(
            FlutterError(
              code: "io_error",
              message: "Failed finalizing iOS export file: \(error.localizedDescription)",
              details: nil
            )
          )
        }
        return
      }

      DispatchQueue.main.async {
        guard let self = self else {
          Self.scrubAndDeleteDirectory(stream.dirURL)
          return
        }
        if self.pendingPickerMode != nil {
          self.ioQueue.async { Self.scrubAndDeleteDirectory(stream.dirURL) }
          result(
            FlutterError(
              code: "picker_busy",
              message: "Another iOS document picker is already active",
              details: nil
            )
          )
          return
        }
        guard let presenter = self.topViewController() else {
          self.ioQueue.async { Self.scrubAndDeleteDirectory(stream.dirURL) }
          result(
            FlutterError(
              code: "no_presenter",
              message: "Unable to locate active iOS view controller to present export sheet",
              details: nil
            )
          )
          return
        }
        self.pendingPickerMode = .exportFile(
          dirURL: stream.dirURL,
          fileURL: stream.fileURL,
          result: result
        )
        let picker = UIDocumentPickerViewController(forExporting: [stream.fileURL], asCopy: true)
        picker.delegate = self
        picker.presentationController?.delegate = self
        presenter.present(picker, animated: true)
      }
    }
  }

  private func handleAbortExportWriteStream(args: [String: Any], result: @escaping FlutterResult) {
    guard let handleId = args["handleId"] as? Int else {
      result(true)
      return
    }
    guard let stream = openExportStreams.removeValue(forKey: handleId) else {
      result(true)
      return
    }
    ioQueue.async {
      try? stream.fileHandle.close()
      Self.scrubAndDeleteDirectory(stream.dirURL)
      DispatchQueue.main.async {
        result(true)
      }
    }
  }

  private func handlePickSecurityScopedDirectory(result: @escaping FlutterResult) {
    if pendingPickerMode != nil {
      result(
        FlutterError(
          code: "picker_busy",
          message: "Another iOS document picker is already active",
          details: nil
        )
      )
      return
    }
    guard let presenter = topViewController() else {
      result(
        FlutterError(
          code: "no_presenter",
          message: "Unable to locate active iOS view controller to present folder picker",
          details: nil
        )
      )
      return
    }
    pendingPickerMode = .directory(result: result)
    let picker = UIDocumentPickerViewController(
      forOpeningContentTypes: [.folder],
      asCopy: false
    )
    picker.allowsMultipleSelection = false
    picker.delegate = self
    picker.presentationController?.delegate = self
    presenter.present(picker, animated: true)
  }

  private func handleReleaseSecurityScopedDirectory(
    args: [String: Any],
    result: @escaping FlutterResult
  ) {
    if let handleId = args["handleId"] as? Int,
       let entry = activeScopedDirs.removeValue(forKey: handleId)
    {
      if entry.hasSecurityScope {
        entry.url.stopAccessingSecurityScopedResource()
      }
    }
    result(true)
  }

  private func handleScrubPickerTempFiles(result: @escaping FlutterResult) {
    ioQueue.async {
      let pickerRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        .resolvingSymlinksInPath()
        .appendingPathComponent("flutter_file_picker", isDirectory: true)
      Self.scrubAndDeleteDirectory(pickerRoot)
      DispatchQueue.main.async {
        result(true)
      }
    }
  }

  // MARK: - UIDocumentPickerDelegate & UIAdaptivePresentationControllerDelegate

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    guard let mode = pendingPickerMode else { return }
    pendingPickerMode = nil

    switch mode {
    case .exportFile(let dirURL, let fileURL, let callback):
      let savedName = urls.first?.lastPathComponent ?? fileURL.lastPathComponent
      ioQueue.async {
        Self.scrubAndDeleteDirectory(dirURL)
      }
      callback(savedName)

    case .directory(let callback):
      guard let pickedURL = urls.first else {
        callback(nil)
        return
      }
      let hasScope = pickedURL.startAccessingSecurityScopedResource()
      let resolvedPath = pickedURL.resolvingSymlinksInPath().path
      let displayName = pickedURL.lastPathComponent.isEmpty
        ? "folder"
        : pickedURL.lastPathComponent
      let id = nextHandleId
      nextHandleId += 1
      activeScopedDirs[id] = SecurityScopedDir(url: pickedURL, hasSecurityScope: hasScope)
      callback([
        "handleId": id,
        "path": resolvedPath,
        "displayName": displayName,
      ])
    }
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    finishCancelledPicker()
  }

  func presentationControllerWillDismiss(_ presentationController: UIPresentationController) {
    guard let coordinator = presentationController.presentedViewController.transitionCoordinator else {
      finishCancelledPicker()
      return
    }
    coordinator.animate(alongsideTransition: nil) { [weak self] context in
      if !context.isCancelled {
        self?.finishCancelledPicker()
      }
    }
  }

  func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
    finishCancelledPicker()
  }

  private func finishCancelledPicker() {
    guard let mode = pendingPickerMode else { return }
    pendingPickerMode = nil
    switch mode {
    case .exportFile(let dirURL, _, let callback):
      ioQueue.async {
        Self.scrubAndDeleteDirectory(dirURL)
      }
      callback(nil)
    case .directory(let callback):
      callback(nil)
    }
  }

  private func topViewController() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .filter {
        $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive
      }
    var window: UIWindow?
    for scene in scenes {
      if let keyWin = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first {
        window = keyWin
        break
      }
    }
    if window == nil {
      window = registrar?.viewController?.view.window
    }
    var top = window?.rootViewController
    while let presented = top?.presentedViewController {
      top = presented
    }
    return top
  }

  private static func scrubAndDeleteDirectory(_ dirURL: URL) {
    let fm = FileManager.default
    guard fm.fileExists(atPath: dirURL.path) else { return }
    if let enumerator = fm.enumerator(
      at: dirURL,
      includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
      options: []
    ) {
      let zeroChunk = Data(count: 65536)
      for case let fileURL as URL in enumerator {
        if let vals = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
           vals.isRegularFile == true,
           let size = vals.fileSize,
           size > 0,
           let fh = try? FileHandle(forWritingTo: fileURL)
        {
          var remaining = size
          while remaining > 0 {
            let step = min(remaining, zeroChunk.count)
            try? fh.write(contentsOf: step == zeroChunk.count ? zeroChunk : zeroChunk.prefix(step))
            remaining -= step
          }
          try? fh.synchronize()
          try? fh.close()
        }
      }
    }
    try? fm.removeItem(at: dirURL)
  }

  private static let keychainService = "com.autonomi.s3nomi.keychain"

  private func handleKeychainWrite(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty,
          let value = args["value"] as? String,
          let data = value.data(using: .utf8)
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account or value", details: nil))
      return
    }
    ioQueue.async {
      let baseQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Self.keychainService,
        kSecAttrAccount as String: account,
      ]
      let updateAttrs: [String: Any] = [
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      var status = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
      if status == errSecItemNotFound {
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        status = SecItemAdd(addQuery as CFDictionary, nil)
      }
      DispatchQueue.main.async {
        if status == errSecSuccess {
          result(true)
        } else {
          result(FlutterError(code: "keychain_write_failed", message: "Keychain OSStatus \(status)", details: nil))
        }
      }
    }
  }

  private func handleKeychainRead(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
      return
    }
    ioQueue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Self.keychainService,
        kSecAttrAccount as String: account,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
      ]
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      DispatchQueue.main.async {
        if status == errSecItemNotFound {
          result(nil)
        } else if status == errSecSuccess,
                  let data = item as? Data,
                  let decoded = String(data: data, encoding: .utf8)
        {
          result(decoded)
        } else {
          result(FlutterError(code: "keychain_read_failed", message: "Keychain OSStatus \(status)", details: nil))
        }
      }
    }
  }

  private func handleKeychainDelete(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
      return
    }
    ioQueue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Self.keychainService,
        kSecAttrAccount as String: account,
      ]
      let status = SecItemDelete(query as CFDictionary)
      DispatchQueue.main.async {
        if status == errSecSuccess {
          result(true)
        } else if status == errSecItemNotFound {
          result(false)
        } else {
          result(FlutterError(code: "keychain_delete_failed", message: "Keychain OSStatus \(status)", details: nil))
        }
      }
    }
  }
}
