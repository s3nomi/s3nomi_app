import AVFoundation
import CoreMedia
import CoreVideo
import Darwin
import Flutter
import Foundation
import UIKit
import UniformTypeIdentifiers

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var storageBridge: S3nomiIosStorageBridge?
  private var qrCameraBridge: S3nomiIosQrCameraBridge?
  private var deepLinkChannel: FlutterMethodChannel?
  private var pendingInitialDeepLink: String?
  private var dartReadyForDeepLinks: Bool = false

  /// Routes incoming `s3nomi://` URLs from both `UIScene` delegates and legacy
  /// `UIApplicationDelegate` hooks, preserving `#fragment` intact without logging the URI.
  @objc @discardableResult
  func handleIncomingDeepLink(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "s3nomi" else {
      return false
    }
    // Preserve #fragment intact and never log the URI.
    let raw = url.absoluteString
    // Only push live once Dart has invoked consumeInitialDeepLink (confirming its
    // MethodCallHandler is registered); otherwise buffer so cold-start URLs are never dropped.
    if dartReadyForDeepLinks, let channel = deepLinkChannel {
      channel.invokeMethod("onDeepLink", arguments: raw)
    } else {
      pendingInitialDeepLink = raw
    }
    return true
  }

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    if let url = launchOptions?[.url] as? URL {
      _ = handleIncomingDeepLink(url)
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    if handleIncomingDeepLink(url) {
      return true
    }
    return super.application(app, open: url, options: options)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "S3nomiIosStorageBridge") {
      self.storageBridge = S3nomiIosStorageBridge(registrar: registrar)
    }
    if let qrRegistrar = engineBridge.pluginRegistry.registrar(forPlugin: "S3nomiIosQrCameraBridge") {
      self.qrCameraBridge = S3nomiIosQrCameraBridge(registrar: qrRegistrar)
    }
    if let dlRegistrar = engineBridge.pluginRegistry.registrar(forPlugin: "S3nomiIosDeepLink") {
      self.dartReadyForDeepLinks = false
      let channel = FlutterMethodChannel(
        name: "com.s3nomi.app/deep_link",
        binaryMessenger: dlRegistrar.messenger()
      )
      channel.setMethodCallHandler { [weak self] call, result in
        if call.method == "consumeInitialDeepLink" {
          self?.dartReadyForDeepLinks = true
          let uri = self?.pendingInitialDeepLink
          self?.pendingInitialDeepLink = nil
          result(uri)
        } else {
          result(FlutterMethodNotImplemented)
        }
      }
      self.deepLinkChannel = channel
    }
  }
}

/// Native iOS storage, streaming document-export, and security-scoped directory bridge
/// exposed over `com.s3nomi.app/apple_storage`.
final class S3nomiIosStorageBridge: NSObject,
  UIDocumentPickerDelegate,
  UIAdaptivePresentationControllerDelegate
{
  static let channelName = "com.s3nomi.app/apple_storage"

  private struct OpenExportStream {
    let fileHandle: FileHandle
    let fileURL: URL
    let dirURL: URL
  }

  private enum PendingPickerMode {
    case exportFile(dirURL: URL, fileURL: URL, result: FlutterResult)
    case directory(result: FlutterResult)
  }

  private weak var registrar: FlutterPluginRegistrar?
  private let channel: FlutterMethodChannel
  private let ioQueue = DispatchQueue(label: "com.s3nomi.app.ios_storage_io", qos: .userInitiated)
  private let stateLock = NSLock()
  private let scopedDirTracker = S3nomiSecurityScopedTracker()

  private var nextHandleId: Int = 1
  private var openExportStreams: [Int: OpenExportStream] = [:]
  private var activeExportDirs: Set<String> = []
  private var activeBackgroundTasks: [Int: UIBackgroundTaskIdentifier] = [:]
  private var pendingPickerMode: PendingPickerMode?
  private var secretScreenProtectionEnabled: Bool = false
  private var privacyOverlayViews: [ObjectIdentifier: UIVisualEffectView] = [:]
  private var lifecycleObservers: [NSObjectProtocol] = []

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
    let center = NotificationCenter.default
    let resignObserver = center.addObserver(
      forName: UIApplication.willResignActiveNotification,
      object: nil,
      queue: nil
    ) { [weak self] _ in
      self?.installPrivacyBlurOverlayIfProtected()
    }
    let activeObserver = center.addObserver(
      forName: UIApplication.didBecomeActiveNotification,
      object: nil,
      queue: nil
    ) { [weak self] _ in
      self?.removePrivacyBlurOverlay()
    }
    self.lifecycleObservers = [resignObserver, activeObserver]
    self.ioQueue.async { [weak self] in
      self?.sweepStaleExportStagingDirectories()
      _ = Self.preparePrivateVaultDirectory()
    }
  }

  deinit {
    for observer in lifecycleObservers {
      NotificationCenter.default.removeObserver(observer)
    }
    lifecycleObservers.removeAll()
    let overlays = Array(privacyOverlayViews.values)
    privacyOverlayViews.removeAll()
    if !overlays.isEmpty {
      if Thread.isMainThread {
        overlays.forEach { $0.removeFromSuperview() }
      } else {
        DispatchQueue.main.async {
          overlays.forEach { $0.removeFromSuperview() }
        }
      }
    }

    stateLock.lock()
    let streams = openExportStreams
    openExportStreams.removeAll()
    activeExportDirs.removeAll()
    let bgTasks = activeBackgroundTasks
    activeBackgroundTasks.removeAll()
    let pending = pendingPickerMode
    pendingPickerMode = nil
    stateLock.unlock()

    for (_, bgTaskId) in bgTasks where bgTaskId != .invalid {
      if Thread.isMainThread {
        UIApplication.shared.endBackgroundTask(bgTaskId)
      } else {
        DispatchQueue.main.async {
          UIApplication.shared.endBackgroundTask(bgTaskId)
        }
      }
    }
    if !bgTasks.isEmpty {
      if Thread.isMainThread {
        UIApplication.shared.isIdleTimerDisabled = false
      } else {
        DispatchQueue.main.async {
          UIApplication.shared.isIdleTimerDisabled = false
        }
      }
    }
    scopedDirTracker.releaseAll()
    for (_, stream) in streams {
      try? stream.fileHandle.close()
      Self.scrubAndDeleteDirectory(stream.dirURL)
    }
    if case .exportFile(let dirURL, _, _) = pending {
      Self.scrubAndDeleteDirectory(dirURL)
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = (call.arguments as? [String: Any]) ?? [:]
    switch call.method {
    case "getAppDownloadsDir":
      handleGetAppDownloadsDir(result: result)
    case "getPrivateVaultDir":
      handleGetPrivateVaultDir(result: result)
    case "excludePathFromBackup":
      handleExcludePathFromBackup(args: args, result: result)
    case "setSecretScreenProtection":
      handleSetSecretScreenProtection(args: args, result: result)
    case "beginBackgroundTransferTask":
      handleBeginBackgroundTransferTask(args: args, result: result)
    case "endBackgroundTransferTask":
      handleEndBackgroundTransferTask(args: args, result: result)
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
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func handleBeginBackgroundTransferTask(
    args: [String: Any],
    result: @escaping FlutterResult
  ) {
    let rawName = (args["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
    let taskName = (rawName?.isEmpty == false) ? rawName! : "s3nomi.transfer"

    let startOnMain = { [weak self] in
      guard let self = self else {
        result(nil)
        return
      }
      self.stateLock.lock()
      let handleId = self.nextHandleId
      self.nextHandleId += 1
      self.stateLock.unlock()

      let bgTaskId = UIApplication.shared.beginBackgroundTask(withName: taskName) { [weak self] in
        self?.handleBackgroundTaskExpiration(handleId: handleId)
      }
      if bgTaskId == .invalid {
        result(nil)
        return
      }

      self.stateLock.lock()
      self.activeBackgroundTasks[handleId] = bgTaskId
      UIApplication.shared.isIdleTimerDisabled = true
      self.stateLock.unlock()
      result(handleId)
    }

    if Thread.isMainThread {
      startOnMain()
    } else {
      DispatchQueue.main.async(execute: startOnMain)
    }
  }

  private func handleBackgroundTaskExpiration(handleId: Int) {
    stateLock.lock()
    let removed = activeBackgroundTasks.removeValue(forKey: handleId)
    stateLock.unlock()
    guard let taskToEnd = removed, taskToEnd != .invalid else { return }

    let endOnMain = { [weak self] in
      if let self = self {
        self.stateLock.lock()
        let empty = self.activeBackgroundTasks.isEmpty
        self.stateLock.unlock()
        if empty {
          UIApplication.shared.isIdleTimerDisabled = false
        }
        self.channel.invokeMethod("onBackgroundTransferExpiring", arguments: ["taskId": handleId])
      }
      UIApplication.shared.endBackgroundTask(taskToEnd)
    }
    if Thread.isMainThread {
      endOnMain()
    } else {
      DispatchQueue.main.async(execute: endOnMain)
    }
  }

  private func handleEndBackgroundTransferTask(
    args: [String: Any],
    result: @escaping FlutterResult
  ) {
    guard let handleId = args["taskId"] as? Int else {
      result(false)
      return
    }
    stateLock.lock()
    let removed = activeBackgroundTasks.removeValue(forKey: handleId)
    stateLock.unlock()
    guard let taskToEnd = removed, taskToEnd != .invalid else {
      result(true)
      return
    }

    let endOnMain = { [weak self] in
      if let self = self {
        self.stateLock.lock()
        let empty = self.activeBackgroundTasks.isEmpty
        self.stateLock.unlock()
        if empty {
          UIApplication.shared.isIdleTimerDisabled = false
        }
      }
      UIApplication.shared.endBackgroundTask(taskToEnd)
      result(true)
    }
    if Thread.isMainThread {
      endOnMain()
    } else {
      DispatchQueue.main.async(execute: endOnMain)
    }
  }

  static func sanitizeFileName(_ raw: String) -> String {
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

  static func resolveCanonicalDirectoryURL(
    _ url: URL,
    fileManager: FileManager = .default
  ) -> URL {
    let isTargetDirectory = url.hasDirectoryPath
    var current = url
    var trailingComponents: [String] = []
    while !fileManager.fileExists(atPath: current.path) && trailingComponents.count < 256 {
      let name = current.lastPathComponent
      let parent = current.deletingLastPathComponent()
      if name.isEmpty || name == "/" || parent.path == current.path {
        break
      }
      trailingComponents.append(name)
      current = parent
    }
    var resolved = current.resolvingSymlinksInPath()
    for (idx, component) in trailingComponents.reversed().enumerated() {
      let isLast = idx == trailingComponents.count - 1
      resolved = resolved.appendingPathComponent(
        component,
        isDirectory: isLast ? isTargetDirectory : true
      )
    }
    return resolved
  }

  @discardableResult
  static func applyPrivateVaultFileProtection(_ url: URL) -> Bool {
    let resolved = url.resolvingSymlinksInPath()
    var targetURL = resolved
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    var excludedOk = false
    do {
      try targetURL.setResourceValues(resourceValues)
      excludedOk = true
    } catch {
      excludedOk = false
    }
    try? FileManager.default.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: resolved.path
    )
    return excludedOk
  }

  @discardableResult
  static func preparePrivateVaultDirectory(fileManager: FileManager = .default) -> URL? {
    guard let appSupportURL = fileManager.urls(
      for: .applicationSupportDirectory,
      in: .userDomainMask
    ).first else {
      return nil
    }
    let resolvedBase = resolveCanonicalDirectoryURL(
      appSupportURL,
      fileManager: fileManager
    )
    let vaultURL = resolvedBase.appendingPathComponent("s3nomi", isDirectory: true)
    try? fileManager.createDirectory(
      at: vaultURL,
      withIntermediateDirectories: true,
      attributes: [
        .posixPermissions: 0o700,
        .protectionKey: FileProtectionType.complete,
      ]
    )
    applyPrivateVaultFileProtection(vaultURL)
    return vaultURL
  }

  private func handleGetAppDownloadsDir(result: @escaping FlutterResult) {
    ioQueue.async { [weak self] in
      self?.sweepStaleExportStagingDirectories()
      _ = Self.preparePrivateVaultDirectory()
      guard let docURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
        DispatchQueue.main.async { result(nil) }
        return
      }
      let resolved = Self.resolveCanonicalDirectoryURL(docURL)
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

  private func handleGetPrivateVaultDir(result: @escaping FlutterResult) {
    ioQueue.async {
      let vaultPath = Self.preparePrivateVaultDirectory()?.path
      DispatchQueue.main.async {
        result(vaultPath)
      }
    }
  }

  private func handleExcludePathFromBackup(
    args: [String: Any],
    result: @escaping FlutterResult
  ) {
    guard let rawPath = (args["path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !rawPath.isEmpty
    else {
      result(false)
      return
    }
    ioQueue.async {
      var st = stat()
      guard lstat(rawPath, &st) == 0, (st.st_mode & S_IFMT) != S_IFLNK else {
        DispatchQueue.main.async { result(false) }
        return
      }
      let targetURL = URL(fileURLWithPath: rawPath).resolvingSymlinksInPath()
      let ok = Self.applyPrivateVaultFileProtection(targetURL)
      DispatchQueue.main.async {
        result(ok)
      }
    }
  }

  private func handleSetSecretScreenProtection(
    args: [String: Any],
    result: @escaping FlutterResult
  ) {
    let enabled = (args["enabled"] as? Bool) ?? false
    stateLock.lock()
    secretScreenProtectionEnabled = enabled
    stateLock.unlock()
    if !enabled {
      removePrivacyBlurOverlay()
    }
    if Thread.isMainThread {
      result(true)
    } else {
      DispatchQueue.main.async {
        result(true)
      }
    }
  }

  private func activeKeyWindowsForPrivacyOverlay() -> [UIWindow] {
    let scenes = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .filter {
        $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive
      }
    var windows: [UIWindow] = []
    for scene in scenes {
      let keyWindows = scene.windows.filter { $0.isKeyWindow }
      if !keyWindows.isEmpty {
        windows.append(contentsOf: keyWindows)
      } else if let firstWindow = scene.windows.first {
        windows.append(firstWindow)
      }
    }
    if windows.isEmpty, let fallbackWindow = registrar?.viewController?.view.window {
      windows.append(fallbackWindow)
    }
    return windows
  }

  private func installPrivacyBlurOverlayIfProtected() {
    let work = { [weak self] in
      guard let self = self else { return }
      self.stateLock.lock()
      let isProtected = self.secretScreenProtectionEnabled
      self.stateLock.unlock()
      guard isProtected else { return }

      for window in self.activeKeyWindowsForPrivacyOverlay() {
        let key = ObjectIdentifier(window)
        if let existing = self.privacyOverlayViews[key], existing.superview === window {
          window.bringSubviewToFront(existing)
          continue
        }
        let blurView = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
        blurView.frame = window.bounds
        blurView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        blurView.isAccessibilityElement = false
        window.addSubview(blurView)
        window.bringSubviewToFront(blurView)
        self.privacyOverlayViews[key] = blurView
      }
    }
    if Thread.isMainThread {
      work()
    } else {
      DispatchQueue.main.async(execute: work)
    }
  }

  private func removePrivacyBlurOverlay() {
    let work = { [weak self] in
      guard let self = self else { return }
      for (_, view) in self.privacyOverlayViews {
        view.removeFromSuperview()
      }
      self.privacyOverlayViews.removeAll()
    }
    if Thread.isMainThread {
      work()
    } else {
      DispatchQueue.main.async(execute: work)
    }
  }

  private func handleOpenExportWriteStream(args: [String: Any], result: @escaping FlutterResult) {
    let rawName = (args["fileName"] as? String) ?? "download.bin"
    let safeName = Self.sanitizeFileName(rawName)

    ioQueue.async { [weak self] in
      let exportRoot = Self.exportRootURL()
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
        guard let self = self else {
          try? handle.close()
          Self.scrubAndDeleteDirectory(stagingDir)
          return
        }
        self.stateLock.lock()
        let id = self.nextHandleId
        self.nextHandleId += 1
        self.openExportStreams[id] = OpenExportStream(
          fileHandle: handle,
          fileURL: fileURL,
          dirURL: stagingDir
        )
        self.stateLock.unlock()

        DispatchQueue.main.async {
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
          let typedBytes = args["bytes"] as? FlutterStandardTypedData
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
    stateLock.lock()
    let stream = openExportStreams[handleId]
    stateLock.unlock()
    guard let stream = stream else {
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
    guard let handleId = args["handleId"] as? Int else {
      result(
        FlutterError(
          code: "invalid_handle",
          message: "No open iOS export stream for handle",
          details: nil
        )
      )
      return
    }
    stateLock.lock()
    let removedStream = openExportStreams.removeValue(forKey: handleId)
    if let s = removedStream {
      activeExportDirs.insert(s.dirURL.standardizedFileURL.path)
      activeExportDirs.insert(s.dirURL.resolvingSymlinksInPath().path)
    }
    stateLock.unlock()
    guard let stream = removedStream else {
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
        self?.unmarkActiveExportDir(stream.dirURL)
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
        self.stateLock.lock()
        let pickerBusy = self.pendingPickerMode != nil
        self.stateLock.unlock()
        if pickerBusy {
          self.ioQueue.async { [weak self] in
            Self.scrubAndDeleteDirectory(stream.dirURL)
            self?.unmarkActiveExportDir(stream.dirURL)
          }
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
          self.ioQueue.async { [weak self] in
            Self.scrubAndDeleteDirectory(stream.dirURL)
            self?.unmarkActiveExportDir(stream.dirURL)
          }
          result(
            FlutterError(
              code: "no_presenter",
              message: "Unable to locate active iOS view controller to present export sheet",
              details: nil
            )
          )
          return
        }
        self.stateLock.lock()
        self.pendingPickerMode = .exportFile(
          dirURL: stream.dirURL,
          fileURL: stream.fileURL,
          result: result
        )
        self.stateLock.unlock()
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
    stateLock.lock()
    let stream = openExportStreams.removeValue(forKey: handleId)
    if let s = stream {
      activeExportDirs.insert(s.dirURL.standardizedFileURL.path)
      activeExportDirs.insert(s.dirURL.resolvingSymlinksInPath().path)
    }
    stateLock.unlock()
    guard let stream = stream else {
      result(true)
      return
    }
    ioQueue.async { [weak self] in
      try? stream.fileHandle.close()
      Self.scrubAndDeleteDirectory(stream.dirURL)
      self?.unmarkActiveExportDir(stream.dirURL)
      DispatchQueue.main.async {
        result(true)
      }
    }
  }

  private func handlePickSecurityScopedDirectory(result: @escaping FlutterResult) {
    stateLock.lock()
    let busy = pendingPickerMode != nil
    stateLock.unlock()
    if busy {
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
    stateLock.lock()
    pendingPickerMode = .directory(result: result)
    stateLock.unlock()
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
    if let handleId = args["handleId"] as? Int {
      _ = scopedDirTracker.release(handleId: handleId)
    }
    result(true)
  }

  private func handleScrubPickerTempFiles(result: @escaping FlutterResult) {
    ioQueue.async { [weak self] in
      let pickerRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        .resolvingSymlinksInPath()
        .appendingPathComponent("flutter_file_picker", isDirectory: true)
      Self.scrubAndDeleteDirectory(pickerRoot)
      self?.sweepStaleExportStagingDirectories()
      DispatchQueue.main.async {
        result(true)
      }
    }
  }

  // MARK: - UIDocumentPickerDelegate & UIAdaptivePresentationControllerDelegate

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    stateLock.lock()
    let mode = pendingPickerMode
    pendingPickerMode = nil
    stateLock.unlock()
    guard let mode = mode else { return }

    switch mode {
    case .exportFile(let dirURL, let fileURL, let callback):
      let savedName = urls.first?.lastPathComponent ?? fileURL.lastPathComponent
      ioQueue.async { [weak self] in
        Self.scrubAndDeleteDirectory(dirURL)
        self?.unmarkActiveExportDir(dirURL)
      }
      callback(savedName)

    case .directory(let callback):
      guard let pickedURL = urls.first else {
        callback(nil)
        return
      }
      let acquired = scopedDirTracker.acquire(
        url: pickedURL,
        startAccess: { $0.startAccessingSecurityScopedResource() },
        stopAccess: { $0.stopAccessingSecurityScopedResource() }
      )
      callback([
        "handleId": acquired.handleId,
        "path": acquired.resolvedPath,
        "displayName": acquired.displayName,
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
    stateLock.lock()
    let mode = pendingPickerMode
    pendingPickerMode = nil
    stateLock.unlock()
    guard let mode = mode else { return }
    switch mode {
    case .exportFile(let dirURL, _, let callback):
      ioQueue.async { [weak self] in
        Self.scrubAndDeleteDirectory(dirURL)
        self?.unmarkActiveExportDir(dirURL)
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

  private static func exportRootURL() -> URL {
    URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
      .resolvingSymlinksInPath()
      .appendingPathComponent("s3nomi_export", isDirectory: true)
  }

  private func unmarkActiveExportDir(_ dirURL: URL) {
    stateLock.lock()
    activeExportDirs.remove(dirURL.standardizedFileURL.path)
    activeExportDirs.remove(dirURL.resolvingSymlinksInPath().path)
    stateLock.unlock()
  }

  private func activeExportDirectoryPathsSnapshot() -> Set<String> {
    stateLock.lock()
    defer { stateLock.unlock() }
    var paths = activeExportDirs
    for (_, stream) in openExportStreams {
      paths.insert(stream.dirURL.standardizedFileURL.path)
      paths.insert(stream.dirURL.resolvingSymlinksInPath().path)
    }
    if case .exportFile(let dirURL, _, _) = pendingPickerMode {
      paths.insert(dirURL.standardizedFileURL.path)
      paths.insert(dirURL.resolvingSymlinksInPath().path)
    }
    return paths
  }

  private func sweepStaleExportStagingDirectories() {
    let exportRoot = Self.exportRootURL()
    let fm = FileManager.default

    var rootStat = stat()
    guard lstat(exportRoot.path, &rootStat) == 0 else { return }
    let rootMode = rootStat.st_mode & S_IFMT
    if rootMode == S_IFLNK {
      return
    }
    guard rootMode == S_IFDIR else { return }
    if let rootVals = try? exportRoot.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey]),
       rootVals.isSymbolicLink == true || rootVals.isDirectory != true
    {
      return
    }

    guard let children = try? fm.contentsOfDirectory(
      at: exportRoot,
      includingPropertiesForKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey],
      options: []
    ) else {
      return
    }

    let activePaths = activeExportDirectoryPathsSnapshot()
    for childURL in children {
      let standardized = childURL.standardizedFileURL.path
      let resolved = childURL.resolvingSymlinksInPath().path
      var st = stat()
      guard lstat(childURL.path, &st) == 0 else { continue }
      let mode = st.st_mode & S_IFMT
      let resourceVals = try? childURL.resourceValues(
        forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]
      )
      if mode == S_IFLNK || resourceVals?.isSymbolicLink == true {
        // Never follow symlinks inside s3nomi_export; unlink only the symlink entry itself.
        _ = Darwin.unlink(childURL.path)
        continue
      }
      if activePaths.contains(standardized) || activePaths.contains(resolved) {
        continue
      }
      if mode == S_IFDIR {
        Self.scrubAndDeleteDirectory(childURL)
      } else if mode == S_IFREG {
        Self.zeroScrubRegularFile(childURL)
        _ = Darwin.unlink(childURL.path)
      } else {
        _ = Darwin.unlink(childURL.path)
      }
    }
  }

  static func zeroScrubRegularFile(_ fileURL: URL) {
    let path = fileURL.path
    if let vals = try? fileURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey]),
       vals.isSymbolicLink == true || vals.isRegularFile != true
    {
      return
    }
    var preStat = stat()
    guard lstat(path, &preStat) == 0,
          (preStat.st_mode & S_IFMT) == S_IFREG
    else {
      return
    }
    let fd = Darwin.open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return }
    defer { _ = Darwin.close(fd) }

    var fdStat = stat()
    guard fstat(fd, &fdStat) == 0,
          (fdStat.st_mode & S_IFMT) == S_IFREG,
          fdStat.st_dev == preStat.st_dev,
          fdStat.st_ino == preStat.st_ino
    else {
      return
    }

    let totalSize = Int64(fdStat.st_size)
    if totalSize > 0 {
      let zeroChunk = [UInt8](repeating: 0, count: 65536)
      var remaining = totalSize
      zeroChunk.withUnsafeBytes { rawBuf in
        guard let basePtr = rawBuf.baseAddress else { return }
        while remaining > 0 {
          let step = Int(min(remaining, Int64(zeroChunk.count)))
          var offset = 0
          while offset < step {
            let written = Darwin.write(fd, basePtr.advanced(by: offset), step - offset)
            if written <= 0 {
              if written < 0 && errno == EINTR {
                continue
              }
              remaining = 0
              break
            }
            offset += written
          }
          if remaining > 0 {
            remaining -= Int64(step)
          }
        }
      }
      _ = Darwin.fsync(fd)
    }
  }

  static func scrubAndDeleteDirectory(_ dirURL: URL) {
    let fm = FileManager.default
    var dirStat = stat()
    guard lstat(dirURL.path, &dirStat) == 0 else { return }
    let dirMode = dirStat.st_mode & S_IFMT
    if let dirVals = try? dirURL.resourceValues(forKeys: [.isSymbolicLinkKey]),
       dirVals.isSymbolicLink == true
    {
      _ = Darwin.unlink(dirURL.path)
      return
    }
    if dirMode == S_IFLNK {
      _ = Darwin.unlink(dirURL.path)
      return
    }
    if dirMode == S_IFREG {
      zeroScrubRegularFile(dirURL)
      _ = Darwin.unlink(dirURL.path)
      return
    }
    guard dirMode == S_IFDIR else {
      _ = Darwin.unlink(dirURL.path)
      return
    }

    if let children = try? fm.contentsOfDirectory(
      at: dirURL,
      includingPropertiesForKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey],
      options: []
    ) {
      for child in children {
        var childStat = stat()
        guard lstat(child.path, &childStat) == 0 else { continue }
        let childMode = childStat.st_mode & S_IFMT
        let childVals = try? child.resourceValues(forKeys: [.isSymbolicLinkKey])
        if childMode == S_IFLNK || childVals?.isSymbolicLink == true {
          _ = Darwin.unlink(child.path)
        } else if childMode == S_IFDIR {
          scrubAndDeleteDirectory(child)
        } else if childMode == S_IFREG {
          zeroScrubRegularFile(child)
          _ = Darwin.unlink(child.path)
        } else {
          _ = Darwin.unlink(child.path)
        }
      }
    }
    _ = Darwin.rmdir(dirURL.path)
  }
}

/// Thread-safe handle registry guaranteeing balanced security-scoped resource cleanup.
final class S3nomiSecurityScopedTracker {
  private struct Entry {
    let url: URL
    let hasSecurityScope: Bool
    let stopAccess: (URL) -> Void
  }

  private let lock = NSLock()
  private var nextHandleId: Int = 1
  private var entries: [Int: Entry] = [:]

  var activeCount: Int {
    lock.lock()
    defer { lock.unlock() }
    return entries.count
  }

  func acquire(
    url: URL,
    startAccess: (URL) -> Bool = { $0.startAccessingSecurityScopedResource() },
    stopAccess: @escaping (URL) -> Void = { $0.stopAccessingSecurityScopedResource() }
  ) -> (handleId: Int, resolvedPath: String, displayName: String) {
    let hasScope = startAccess(url)
    let resolvedPath = S3nomiIosStorageBridge.resolveCanonicalDirectoryURL(url).path
    let displayName = url.lastPathComponent.isEmpty ? "folder" : url.lastPathComponent
    lock.lock()
    let id = nextHandleId
    nextHandleId += 1
    entries[id] = Entry(url: url, hasSecurityScope: hasScope, stopAccess: stopAccess)
    lock.unlock()
    return (id, resolvedPath, displayName)
  }

  @discardableResult
  func release(handleId: Int) -> Bool {
    lock.lock()
    let removed = entries.removeValue(forKey: handleId)
    lock.unlock()
    guard let entry = removed else { return false }
    if entry.hasSecurityScope {
      entry.stopAccess(entry.url)
    }
    return true
  }

  func releaseAll() {
    lock.lock()
    let snapshot = entries
    entries.removeAll()
    lock.unlock()
    for (_, entry) in snapshot where entry.hasSecurityScope {
      entry.stopAccess(entry.url)
    }
  }
}

/// On-demand single-frame iOS QR luminance camera bridge over `com.s3nomi.app/qr_camera`.
final class S3nomiIosQrCameraBridge: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
  static let channelName = "com.s3nomi.app/qr_camera"
  static let methodCaptureQrLumaFrame = "captureQrLumaFrame"
  static let maxLumaDimension = 1024

  private let channel: FlutterMethodChannel
  private let sessionControlQueue = DispatchQueue(
    label: "com.s3nomi.app.ios_qr_camera_control",
    qos: .userInitiated
  )
  private let videoOutputQueue = DispatchQueue(
    label: "com.s3nomi.app.ios_qr_camera_output",
    qos: .userInitiated
  )
  private let stateLock = NSLock()

  private var pendingResult: FlutterResult?
  private var frameHandled: Bool = false
  private var warmupFramesSkipped: Int = 0
  private var captureSession: AVCaptureSession?
  private var videoOutput: AVCaptureVideoDataOutput?
  private var timeoutWorkItem: DispatchWorkItem?

  init(registrar: FlutterPluginRegistrar) {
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
    finishPendingWithError(
      code: "camera_cancelled",
      message: "QR camera capture cancelled during teardown."
    )
    stopAndReleaseSession()
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == Self.methodCaptureQrLumaFrame else {
      result(FlutterMethodNotImplemented)
      return
    }
    stateLock.lock()
    if pendingResult != nil {
      stateLock.unlock()
      result(
        FlutterError(
          code: "camera_busy",
          message: "Another QR camera capture is already in progress.",
          details: nil
        )
      )
      return
    }
    pendingResult = result
    frameHandled = false
    warmupFramesSkipped = 0
    stateLock.unlock()

    // Check/request `.video` camera authorization strictly on demand.
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      sessionControlQueue.async { [weak self] in
        self?.startSingleFrameCapture()
      }
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        guard let self = self else { return }
        if granted {
          self.sessionControlQueue.async {
            self.startSingleFrameCapture()
          }
        } else {
          self.finishPendingWithError(
            code: "camera_permission_denied",
            message: "Camera permission is required to scan QR codes."
          )
        }
      }
    case .denied, .restricted:
      finishPendingWithError(
        code: "camera_permission_denied",
        message: "Camera permission is denied or restricted."
      )
    @unknown default:
      finishPendingWithError(
        code: "camera_permission_denied",
        message: "Camera permission status is unavailable."
      )
    }
  }

  private func startSingleFrameCapture() {
    stateLock.lock()
    let stillActive = pendingResult != nil && !frameHandled
    stateLock.unlock()
    guard stillActive else { return }

    let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
      ?? AVCaptureDevice.default(for: .video)
    guard let captureDevice = device else {
      finishPendingWithError(
        code: "camera_unavailable",
        message: "No video camera is available on this device."
      )
      return
    }

    do {
      let input = try AVCaptureDeviceInput(device: captureDevice)
      let session = AVCaptureSession()
      session.beginConfiguration()
      if session.canSetSessionPreset(.hd1280x720) {
        session.sessionPreset = .hd1280x720
      } else if session.canSetSessionPreset(.vga640x480) {
        session.sessionPreset = .vga640x480
      }

      let output = AVCaptureVideoDataOutput()
      output.alwaysDiscardsLateVideoFrames = true
      output.videoSettings = [
        kCVPixelBufferPixelFormatTypeKey as String: Int(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)
      ]
      guard session.canAddInput(input), session.canAddOutput(output) else {
        session.commitConfiguration()
        finishPendingWithError(
          code: "camera_unavailable",
          message: "Unable to configure video capture session for QR frame input."
        )
        return
      }
      session.addInput(input)
      session.addOutput(output)
      session.commitConfiguration()
      output.setSampleBufferDelegate(self, queue: videoOutputQueue)

      let timeout = DispatchWorkItem { [weak self] in
        self?.finishPendingWithError(
          code: "camera_timeout",
          message: "Timed out waiting for a QR camera frame."
        )
        self?.stopAndReleaseSession()
      }

      stateLock.lock()
      self.captureSession = session
      self.videoOutput = output
      self.timeoutWorkItem = timeout
      stateLock.unlock()

      sessionControlQueue.asyncAfter(deadline: .now() + 10.0, execute: timeout)
      session.startRunning()
    } catch {
      finishPendingWithError(
        code: "camera_unavailable",
        message: "Failed opening camera input: \(error.localizedDescription)"
      )
      stopAndReleaseSession()
    }
  }

  func captureOutput(
    _ output: AVCaptureOutput,
    didOutput sampleBuffer: CMSampleBuffer,
    from connection: AVCaptureConnection
  ) {
    stateLock.lock()
    let shouldProcess = pendingResult != nil && !frameHandled
    stateLock.unlock()
    guard shouldProcess else { return }

    guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
    CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
    defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

    guard CVPixelBufferGetPlaneCount(pixelBuffer) >= 1 else { return }
    let srcW = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
    let srcH = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
    let bytesPerRow = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
    guard srcW > 0, srcH > 0, bytesPerRow >= srcW,
          let baseAddress = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0) else {
      return
    }

    let (outW, outH) = Self.computeScaledDimensions(srcW: srcW, srcH: srcH)
    let pixelCount = outW * outH
    var tempLuma = [UInt8](repeating: 0, count: pixelCount)
    defer {
      tempLuma.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
          memset(base, 0, raw.count)
        }
      }
    }

    let planePtr = baseAddress.assumingMemoryBound(to: UInt8.self)
    var hasNonZeroPixel = false
    if outW == srcW && outH == srcH {
      for y in 0..<outH {
        let rowStart = planePtr.advanced(by: y * bytesPerRow)
        let dstOffset = y * outW
        for x in 0..<outW {
          let v = rowStart[x]
          if v != 0 { hasNonZeroPixel = true }
          tempLuma[dstOffset + x] = v
        }
      }
    } else {
      for y in 0..<outH {
        let sy = min(srcH - 1, (y * srcH) / outH)
        let rowStart = planePtr.advanced(by: sy * bytesPerRow)
        let dstOffset = y * outW
        for x in 0..<outW {
          let sx = min(srcW - 1, (x * srcW) / outW)
          let v = rowStart[sx]
          if v != 0 { hasNonZeroPixel = true }
          tempLuma[dstOffset + x] = v
        }
      }
    }

    stateLock.lock()
    if !hasNonZeroPixel && warmupFramesSkipped < 2 {
      warmupFramesSkipped += 1
      stateLock.unlock()
      return
    }
    guard let callback = pendingResult, !frameHandled else {
      stateLock.unlock()
      return
    }
    frameHandled = true
    pendingResult = nil
    let timeout = timeoutWorkItem
    timeoutWorkItem = nil
    stateLock.unlock()

    timeout?.cancel()
    let lumaData = Data(tempLuma)
    sessionControlQueue.async { [weak self] in
      self?.stopAndReleaseSession()
    }
    DispatchQueue.main.async {
      callback([
        "luma": FlutterStandardTypedData(bytes: lumaData),
        "width": outW,
        "height": outH,
      ])
    }
  }

  private func finishPendingWithError(code: String, message: String) {
    stateLock.lock()
    let callback = pendingResult
    pendingResult = nil
    frameHandled = true
    let timeout = timeoutWorkItem
    timeoutWorkItem = nil
    stateLock.unlock()

    timeout?.cancel()
    guard let callback = callback else { return }
    DispatchQueue.main.async {
      callback(FlutterError(code: code, message: message, details: nil))
    }
  }

  private func stopAndReleaseSession() {
    stateLock.lock()
    let session = captureSession
    let output = videoOutput
    let timeout = timeoutWorkItem
    captureSession = nil
    videoOutput = nil
    timeoutWorkItem = nil
    stateLock.unlock()

    timeout?.cancel()
    output?.setSampleBufferDelegate(nil, queue: nil)
    if let session = session, session.isRunning {
      session.stopRunning()
    }
  }

  private static func computeScaledDimensions(srcW: Int, srcH: Int) -> (Int, Int) {
    if srcW <= maxLumaDimension && srcH <= maxLumaDimension {
      return (srcW, srcH)
    }
    if srcW >= srcH {
      let outH = max(1, (srcH * maxLumaDimension) / srcW)
      return (maxLumaDimension, outH)
    }
    let outW = max(1, (srcW * maxLumaDimension) / srcH)
    return (outW, maxLumaDimension)
  }
}
