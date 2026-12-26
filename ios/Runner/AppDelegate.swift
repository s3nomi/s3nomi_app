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

  override func applicationWillTerminate(_ application: UIApplication) {
    storageBridge?.performTerminationSweep()
    super.applicationWillTerminate(application)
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
      self?.sweepStaleIncomingAndShareTempDirectories(includeFreshShareDownloads: true)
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

  func performTerminationSweep() {
    ioQueue.sync {
      sweepStaleExportStagingDirectories()
      sweepStaleIncomingAndShareTempDirectories(includeFreshShareDownloads: true)
    }
  }

  private func handleGetAppDownloadsDir(result: @escaping FlutterResult) {
    ioQueue.async { [weak self] in
      self?.sweepStaleExportStagingDirectories()
      self?.sweepStaleIncomingAndShareTempDirectories(includeFreshShareDownloads: false)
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

  private func shouldBlurImmediatelyForCurrentAppState() -> Bool {
    if UIApplication.shared.applicationState != .active {
      return true
    }
    return UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .contains {
        $0.activationState == .foregroundInactive || $0.activationState == .background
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
    let applyAndFinish = { [weak self] in
      if let self = self {
        self.stateLock.lock()
        let currentEnabled = self.secretScreenProtectionEnabled
        self.stateLock.unlock()
        if !currentEnabled {
          self.removePrivacyBlurOverlay()
        } else if self.shouldBlurImmediatelyForCurrentAppState() {
          self.installPrivacyBlurOverlayIfProtected()
        }
      }
      result(true)
    }
    if Thread.isMainThread {
      applyAndFinish()
    } else {
      DispatchQueue.main.async(execute: applyAndFinish)
    }
  }

  private func activeKeyWindowsForPrivacyOverlay() -> [UIWindow] {
    let scenes = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .filter {
        $0.activationState == .foregroundActive ||
          $0.activationState == .foregroundInactive ||
          $0.activationState == .background
      }
    var seen = Set<ObjectIdentifier>()
    var windows: [UIWindow] = []
    for scene in scenes {
      for window in scene.windows where !window.isHidden && window.alpha > 0 {
        let id = ObjectIdentifier(window)
        if seen.insert(id).inserted {
          windows.append(window)
        }
      }
    }
    if let fallbackWindow = registrar?.viewController?.view.window,
       !fallbackWindow.isHidden,
       fallbackWindow.alpha > 0 {
      let id = ObjectIdentifier(fallbackWindow)
      if seen.insert(id).inserted {
        windows.append(fallbackWindow)
      }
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
      self?.sweepStaleIncomingAndShareTempDirectories(includeFreshShareDownloads: false)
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

  private static func temporaryRootURL() -> URL {
    URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
      .resolvingSymlinksInPath()
  }

  private static func documentsInboxURL() -> URL? {
    guard let docURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
      return nil
    }
    return resolveCanonicalDirectoryURL(docURL)
      .appendingPathComponent("Inbox", isDirectory: true)
  }

  /// `lstat`-safely zero-scrubs and deletes UIKit incoming picker copies
  /// (`Documents/Inbox`, `tmp/flutter_file_picker`, `tmp/*-Inbox`,
  /// `tmp/DocumentPickerIncoming`, `tmp/com.apple.DocumentManager*`) and stale
  /// `tmp/s3nomi_share_dl_*` staging directories without following symlinks.
  private func sweepStaleIncomingAndShareTempDirectories(includeFreshShareDownloads: Bool) {
    let fm = FileManager.default
    let activePaths = activeExportDirectoryPathsSnapshot()
    let nowEpoch = Date().timeIntervalSince1970
    let staleShareAgeSeconds: TimeInterval = 3600

    if let inboxURL = Self.documentsInboxURL() {
      var inboxStat = stat()
      if lstat(inboxURL.path, &inboxStat) == 0 {
        let mode = inboxStat.st_mode & S_IFMT
        if mode == S_IFLNK {
          _ = Darwin.unlink(inboxURL.path)
        } else {
          let std = inboxURL.standardizedFileURL.path
          let res = inboxURL.resolvingSymlinksInPath().path
          if !activePaths.contains(std) && !activePaths.contains(res) {
            Self.scrubAndDeleteDirectory(inboxURL)
          }
        }
      }
    }

    let tmpRoot = Self.temporaryRootURL()
    var tmpStat = stat()
    guard lstat(tmpRoot.path, &tmpStat) == 0,
          (tmpStat.st_mode & S_IFMT) == S_IFDIR
    else {
      return
    }
    if let tmpVals = try? tmpRoot.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey]),
       tmpVals.isSymbolicLink == true || tmpVals.isDirectory != true
    {
      return
    }

    guard let children = try? fm.contentsOfDirectory(
      at: tmpRoot,
      includingPropertiesForKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey],
      options: []
    ) else {
      return
    }

    for childURL in children {
      let name = childURL.lastPathComponent
      let isPickerInbox = name == "flutter_file_picker"
        || name == "DocumentPickerIncoming"
        || name.hasSuffix("-Inbox")
        || name.hasPrefix("com.apple.DocumentManager")
      let isShareDownloadDir = name.hasPrefix("s3nomi_share_dl_")
      guard isPickerInbox || isShareDownloadDir else { continue }

      var childStat = stat()
      guard lstat(childURL.path, &childStat) == 0 else { continue }
      let mode = childStat.st_mode & S_IFMT
      let childVals = try? childURL.resourceValues(
        forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]
      )
      if mode == S_IFLNK || childVals?.isSymbolicLink == true {
        _ = Darwin.unlink(childURL.path)
        continue
      }

      let std = childURL.standardizedFileURL.path
      let res = childURL.resolvingSymlinksInPath().path
      if activePaths.contains(std) || activePaths.contains(res) {
        continue
      }

      if isShareDownloadDir && !includeFreshShareDownloads {
        let mtime = TimeInterval(childStat.st_mtimespec.tv_sec)
        if nowEpoch - mtime < staleShareAgeSeconds {
          continue
        }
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

  private static func exportRootURL() -> URL {
    temporaryRootURL()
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

/// Native iOS QR camera bridge over `com.s3nomi.app/qr_camera`.
///
/// Supports both the live in-app viewfinder + aiming reticule session
/// (`startQrScanSession` / `stopQrScanSession` with streaming `onQrLumaFrame`
/// and `onQrScanClosed` callbacks) and legacy single-frame `captureQrLumaFrame`.
final class S3nomiIosQrCameraBridge: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
  static let channelName = "com.s3nomi.app/qr_camera"
  static let methodStartQrScanSession = "startQrScanSession"
  static let methodStopQrScanSession = "stopQrScanSession"
  static let methodCaptureQrLumaFrame = "captureQrLumaFrame"
  static let eventOnQrLumaFrame = "onQrLumaFrame"
  static let eventOnQrScanClosed = "onQrScanClosed"
  static let maxLumaDimension = 1024
  static let defaultScanMaxDimension = 1440
  static let minScanMaxDimension = 480
  static let maxScanMaxDimension = 2048
  static let scanCropPercent = 75
  static let warmupSeconds: CFAbsoluteTime = 0.15

  private let channel: FlutterMethodChannel
  private weak var registrar: FlutterPluginRegistrar?
  private let sessionControlQueue = DispatchQueue(
    label: "com.s3nomi.app.ios_qr_camera_control",
    qos: .userInitiated
  )
  private let videoOutputQueue = DispatchQueue(
    label: "com.s3nomi.app.ios_qr_camera_output",
    qos: .userInitiated
  )
  private let stateLock = NSLock()

  // Legacy single-frame state.
  private var pendingResult: FlutterResult?
  private var frameHandled: Bool = false
  private var warmupFramesSkipped: Int = 0
  private var timeoutWorkItem: DispatchWorkItem?

  // Live streaming scan session state.
  private var activeSessionId: UInt64 = 0
  private var isLiveSessionActive: Bool = false
  private var liveSessionStarted: Bool = false
  private var liveSessionStartResult: FlutterResult?
  private var liveSessionMaxDimension: Int = defaultScanMaxDimension
  private var liveSessionStrings: S3nomiQrScannerStrings = .defaults
  private var liveSessionStartedAt: CFAbsoluteTime = 0
  private var liveFrameInFlight: Bool = false
  private var liveClosedEmitted: Bool = false
  private var scannerViewController: S3nomiQrScannerViewController?
  private var runtimeErrorObserver: NSObjectProtocol?

  private var captureDevice: AVCaptureDevice?
  private var captureSession: AVCaptureSession?
  private var videoOutput: AVCaptureVideoDataOutput?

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
    let legacyCb = pendingResult
    pendingResult = nil
    frameHandled = true
    timeoutWorkItem?.cancel()
    timeoutWorkItem = nil

    let liveStartCb = liveSessionStartResult
    liveSessionStartResult = nil
    isLiveSessionActive = false
    liveSessionStarted = false
    liveFrameInFlight = false
    let vc = scannerViewController
    scannerViewController = nil
    let observer = runtimeErrorObserver
    runtimeErrorObserver = nil
    let device = captureDevice
    let session = captureSession
    let output = videoOutput
    captureDevice = nil
    captureSession = nil
    videoOutput = nil

    if let observer = observer {
      NotificationCenter.default.removeObserver(observer)
    }
    output?.setSampleBufferDelegate(nil, queue: nil)
    if let device = device, device.hasTorch, device.torchMode != .off {
      do {
        try device.lockForConfiguration()
        device.torchMode = .off
        device.unlockForConfiguration()
      } catch {
      }
    }
    sessionControlQueue.async {
      if let session = session, session.isRunning {
        session.stopRunning()
      }
    }
    DispatchQueue.main.async {
      if let vc = vc, vc.presentingViewController != nil {
        vc.dismiss(animated: false)
      }
      legacyCb?(FlutterError(
        code: "camera_cancelled",
        message: "QR camera capture cancelled during teardown.",
        details: nil
      ))
      liveStartCb?(FlutterError(
        code: "camera_cancelled",
        message: "QR scan session cancelled during teardown.",
        details: nil
      ))
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case Self.methodStartQrScanSession:
      handleStartScanSession(call: call, result: result)
    case Self.methodStopQrScanSession:
      stopLiveSession(emitClosed: false, reason: nil, message: nil)
      result(true)
    case Self.methodCaptureQrLumaFrame:
      handleLegacySingleFrame(result: result)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // MARK: - Live Viewfinder Scan Session

  private func handleStartScanSession(call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any]
    let rawMax = (args?["maxDimension"] as? NSNumber)?.intValue
    let clampedMax = Self.clampScanMaxDimension(rawMax)
    let scannerStrings = S3nomiQrScannerStrings.fromArgs(args)

    stateLock.lock()
    if pendingResult != nil || isLiveSessionActive {
      stateLock.unlock()
      result(
        FlutterError(
          code: "camera_busy",
          message: "Another QR camera capture or scan session is already active.",
          details: nil
        )
      )
      return
    }
    activeSessionId &+= 1
    let sessionId = activeSessionId
    isLiveSessionActive = true
    liveSessionStarted = false
    liveSessionStartResult = result
    liveSessionMaxDimension = clampedMax
    liveSessionStrings = scannerStrings
    liveFrameInFlight = false
    liveClosedEmitted = false
    stateLock.unlock()

    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      startLiveSessionAfterAuth(sessionId: sessionId)
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        guard let self = self else { return }
        if granted {
          self.startLiveSessionAfterAuth(sessionId: sessionId)
        } else {
          self.failLiveSessionStart(
            sessionId: sessionId,
            code: "camera_permission_denied",
            message: "Camera access was denied"
          )
        }
      }
    case .denied, .restricted:
      failLiveSessionStart(
        sessionId: sessionId,
        code: "camera_permission_denied",
        message: "Camera access was denied"
      )
    @unknown default:
      failLiveSessionStart(
        sessionId: sessionId,
        code: "camera_permission_denied",
        message: "Camera access was denied"
      )
    }
  }

  private func startLiveSessionAfterAuth(sessionId: UInt64) {
    sessionControlQueue.async { [weak self] in
      guard let self = self else { return }
      self.stateLock.lock()
      let stillValid = self.isLiveSessionActive && self.activeSessionId == sessionId
      self.stateLock.unlock()
      guard stillValid else { return }

      let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
        ?? AVCaptureDevice.default(for: .video)
      guard let selectedDevice = device else {
        self.failLiveSessionStart(
          sessionId: sessionId,
          code: "camera_unavailable",
          message: "No video camera is available on this device."
        )
        return
      }

      do {
        Self.configureDeviceForQr(selectedDevice)
        let input = try AVCaptureDeviceInput(device: selectedDevice)
        let session = AVCaptureSession()
        session.beginConfiguration()
        if session.canSetSessionPreset(.hd1920x1080) {
          session.sessionPreset = .hd1920x1080
        } else if session.canSetSessionPreset(.hd1280x720) {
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
          self.failLiveSessionStart(
            sessionId: sessionId,
            code: "camera_unavailable",
            message: "Unable to configure video capture session for QR scanning."
          )
          return
        }
        session.addInput(input)
        session.addOutput(output)
        session.commitConfiguration()
        output.setSampleBufferDelegate(self, queue: self.videoOutputQueue)

        let observer = NotificationCenter.default.addObserver(
          forName: .AVCaptureSessionRuntimeError,
          object: session,
          queue: nil
        ) { [weak self] notification in
          guard let self = self else { return }
          let nsError = notification.userInfo?[AVCaptureSessionErrorKey] as? NSError
          let detail = nsError?.localizedDescription ?? "Camera capture session encountered a runtime error."
          self.stateLock.lock()
          let matches = self.isLiveSessionActive && self.activeSessionId == sessionId
          let wasStarted = self.liveSessionStarted
          self.stateLock.unlock()
          guard matches else { return }
          if !wasStarted {
            self.failLiveSessionStart(sessionId: sessionId, code: "camera_unavailable", message: detail)
          } else {
            self.stopLiveSessionIfMatch(
              sessionId: sessionId,
              emitClosed: true,
              reason: "error",
              message: detail
            )
          }
        }

        self.stateLock.lock()
        guard self.isLiveSessionActive && self.activeSessionId == sessionId else {
          self.stateLock.unlock()
          NotificationCenter.default.removeObserver(observer)
          output.setSampleBufferDelegate(nil, queue: nil)
          return
        }
        self.captureDevice = selectedDevice
        self.captureSession = session
        self.videoOutput = output
        self.runtimeErrorObserver = observer
        self.stateLock.unlock()

        DispatchQueue.main.async { [weak self] in
          guard let self = self else { return }
          self.presentScannerUI(
            sessionId: sessionId,
            session: session,
            device: selectedDevice
          )
        }
      } catch {
        self.failLiveSessionStart(
          sessionId: sessionId,
          code: "camera_unavailable",
          message: "Failed opening camera input: \(error.localizedDescription)"
        )
      }
    }
  }

  private func presentScannerUI(
    sessionId: UInt64,
    session: AVCaptureSession,
    device: AVCaptureDevice
  ) {
    stateLock.lock()
    let stillValid = isLiveSessionActive && activeSessionId == sessionId
    let uiStrings = liveSessionStrings
    stateLock.unlock()
    guard stillValid else { return }

    guard let presenter = topViewController() else {
      failLiveSessionStart(
        sessionId: sessionId,
        code: "camera_unavailable",
        message: "Unable to locate an active view controller to present the QR scanner."
      )
      return
    }

    let scannerVC = S3nomiQrScannerViewController(
      captureSession: session,
      hasTorch: device.hasTorch,
      strings: uiStrings,
      onCancel: { [weak self] in
        self?.stopLiveSessionIfMatch(
          sessionId: sessionId,
          emitClosed: true,
          reason: "cancelled",
          message: nil
        )
      },
      onToggleTorch: { [weak self] enabled in
        self?.setTorch(enabled: enabled, for: sessionId) ?? false
      }
    )
    scannerVC.modalPresentationStyle = .fullScreen

    stateLock.lock()
    scannerViewController = scannerVC
    stateLock.unlock()

    presenter.present(scannerVC, animated: true) { [weak self] in
      guard let self = self else {
        if scannerVC.presentingViewController != nil {
          scannerVC.dismiss(animated: false)
        }
        return
      }
      self.stateLock.lock()
      let stillActive = self.isLiveSessionActive && self.activeSessionId == sessionId
      guard stillActive else {
        self.stateLock.unlock()
        if scannerVC.presentingViewController != nil {
          scannerVC.dismiss(animated: false)
        }
        return
      }
      self.liveSessionStarted = true
      self.liveSessionStartedAt = CFAbsoluteTimeGetCurrent()
      let startCb = self.liveSessionStartResult
      self.liveSessionStartResult = nil
      self.stateLock.unlock()

      self.sessionControlQueue.async { [weak self] in
        guard let self = self else {
          if session.isRunning {
            session.stopRunning()
          }
          return
        }
        self.stateLock.lock()
        let stillActive = self.isLiveSessionActive &&
          self.activeSessionId == sessionId &&
          self.captureSession === session
        self.stateLock.unlock()
        guard stillActive else {
          if session.isRunning {
            session.stopRunning()
          }
          return
        }
        if !session.isRunning {
          session.startRunning()
        }
      }
      startCb?(true)
    }
  }

  private func setTorch(enabled: Bool, for sessionId: UInt64) -> Bool {
    stateLock.lock()
    let matches = isLiveSessionActive && activeSessionId == sessionId
    let device = captureDevice
    stateLock.unlock()
    guard matches, let target = device, target.hasTorch, target.isTorchAvailable else {
      return false
    }
    let mode: AVCaptureDevice.TorchMode = enabled ? .on : .off
    guard target.isTorchModeSupported(mode) else { return false }
    do {
      try target.lockForConfiguration()
      target.torchMode = mode
      target.unlockForConfiguration()
      return enabled
    } catch {
      return false
    }
  }

  private func failLiveSessionStart(sessionId: UInt64, code: String, message: String) {
    stateLock.lock()
    guard isLiveSessionActive && activeSessionId == sessionId else {
      stateLock.unlock()
      return
    }
    let startCb = liveSessionStartResult
    liveSessionStartResult = nil
    isLiveSessionActive = false
    liveSessionStarted = false
    liveFrameInFlight = false
    let vc = scannerViewController
    scannerViewController = nil
    stateLock.unlock()

    stopAndReleaseSession()
    DispatchQueue.main.async {
      vc?.dismiss(animated: true)
      startCb?(FlutterError(code: code, message: message, details: nil))
    }
  }

  private func stopLiveSessionIfMatch(
    sessionId: UInt64,
    emitClosed: Bool,
    reason: String?,
    message: String?
  ) {
    stateLock.lock()
    guard isLiveSessionActive && activeSessionId == sessionId else {
      stateLock.unlock()
      return
    }
    let shouldEmit = emitClosed && reason != nil && !liveClosedEmitted && liveSessionStarted
    if shouldEmit {
      liveClosedEmitted = true
    }
    let startCb = liveSessionStartResult
    liveSessionStartResult = nil
    isLiveSessionActive = false
    liveSessionStarted = false
    liveFrameInFlight = false
    let vc = scannerViewController
    scannerViewController = nil
    stateLock.unlock()

    stopAndReleaseSession()
    DispatchQueue.main.async { [weak self] in
      if let vc = vc, vc.presentingViewController != nil {
        vc.dismiss(animated: true)
      }
      if let startCb = startCb {
        startCb(FlutterError(code: "camera_cancelled", message: "QR scan session was cancelled", details: nil))
      } else if shouldEmit, let reason = reason {
        var closedArgs: [String: Any] = ["reason": reason]
        if let message = message {
          closedArgs["message"] = message
        } else {
          closedArgs["message"] = NSNull()
        }
        self?.channel.invokeMethod(
          Self.eventOnQrScanClosed,
          arguments: closedArgs
        )
      }
    }
  }

  private func stopLiveSession(emitClosed: Bool, reason: String?, message: String?) {
    stateLock.lock()
    guard isLiveSessionActive else {
      stateLock.unlock()
      return
    }
    let sessionId = activeSessionId
    stateLock.unlock()
    stopLiveSessionIfMatch(
      sessionId: sessionId,
      emitClosed: emitClosed,
      reason: reason,
      message: message
    )
  }

  // MARK: - Legacy Single-Frame Capture

  private func handleLegacySingleFrame(result: @escaping FlutterResult) {
    stateLock.lock()
    if pendingResult != nil || isLiveSessionActive {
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

    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      sessionControlQueue.async { [weak self] in
        self?.startSingleFrameCapture()
      }
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        guard let self = self else { return }
        if granted {
          self.sessionControlQueue.async { [weak self] in
            self?.startSingleFrameCapture()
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
      Self.configureDeviceForQr(captureDevice)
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
      self.captureDevice = captureDevice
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

  // MARK: - Frame Extraction & Backpressure

  func captureOutput(
    _ output: AVCaptureOutput,
    didOutput sampleBuffer: CMSampleBuffer,
    from connection: AVCaptureConnection
  ) {
    stateLock.lock()
    let liveMode = isLiveSessionActive && liveSessionStarted
    let liveSessionId = activeSessionId
    let liveMaxDim = liveSessionMaxDimension
    let liveStartedAt = liveSessionStartedAt
    let liveBusy = liveFrameInFlight
    let legacyMode = pendingResult != nil && !frameHandled
    stateLock.unlock()

    if liveMode {
      if liveBusy { return }
      guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
      guard let lumaBuffer = Self.extractCenterSquareLuma(
        from: pixelBuffer,
        maxDimension: liveMaxDim,
        cropPercent: Self.scanCropPercent
      ) else { return }

      if !lumaBuffer.hasNonZero && (CFAbsoluteTimeGetCurrent() - liveStartedAt) < Self.warmupSeconds {
        lumaBuffer.scrub()
        return
      }

      stateLock.lock()
      guard isLiveSessionActive && activeSessionId == liveSessionId && liveSessionStarted && !liveFrameInFlight else {
        stateLock.unlock()
        lumaBuffer.scrub()
        return
      }
      liveFrameInFlight = true
      stateLock.unlock()

      let outW = lumaBuffer.width
      let outH = lumaBuffer.height
      DispatchQueue.main.async { [weak self] in
        guard let self = self else {
          lumaBuffer.scrub()
          return
        }
        self.stateLock.lock()
        let stillValid = self.isLiveSessionActive && self.activeSessionId == liveSessionId && self.liveSessionStarted
        self.stateLock.unlock()
        guard stillValid else {
          lumaBuffer.scrub()
          self.releaseLiveFrameFlag(sessionId: liveSessionId)
          return
        }
        let frameArgs: [String: Any] = [
          "luma": lumaBuffer.makeFlutterTypedData(),
          "width": outW,
          "height": outH,
        ]
        self.channel.invokeMethod(
          Self.eventOnQrLumaFrame,
          arguments: frameArgs
        ) { [weak self] response in
          lumaBuffer.scrub()
          guard let self = self else { return }
          self.releaseLiveFrameFlag(sessionId: liveSessionId)
          if (response as? Bool) == true {
            self.stopLiveSessionIfMatch(
              sessionId: liveSessionId,
              emitClosed: false,
              reason: nil,
              message: nil
            )
          }
        }
      }
      return
    }

    guard legacyMode else { return }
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
        if let base = raw.baseAddress, raw.count > 0 {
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
      let framePayload: [String: Any] = [
        "luma": FlutterStandardTypedData(bytes: lumaData),
        "width": outW,
        "height": outH,
      ]
      callback(framePayload)
    }
  }

  private func releaseLiveFrameFlag(sessionId: UInt64) {
    stateLock.lock()
    if activeSessionId == sessionId {
      liveFrameInFlight = false
    }
    stateLock.unlock()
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
    let device = captureDevice
    let session = captureSession
    let output = videoOutput
    let timeout = timeoutWorkItem
    let observer = runtimeErrorObserver
    captureDevice = nil
    captureSession = nil
    videoOutput = nil
    timeoutWorkItem = nil
    runtimeErrorObserver = nil
    stateLock.unlock()

    timeout?.cancel()
    if let observer = observer {
      NotificationCenter.default.removeObserver(observer)
    }
    output?.setSampleBufferDelegate(nil, queue: nil)
    if let device = device, device.hasTorch, device.torchMode != .off {
      do {
        try device.lockForConfiguration()
        device.torchMode = .off
        device.unlockForConfiguration()
      } catch {
      }
    }
    sessionControlQueue.async {
      if let session = session, session.isRunning {
        session.stopRunning()
      }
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

  private static func configureDeviceForQr(_ device: AVCaptureDevice) {
    do {
      try device.lockForConfiguration()
      if device.isFocusModeSupported(.continuousAutoFocus) {
        device.focusMode = .continuousAutoFocus
      }
      if device.isAutoFocusRangeRestrictionSupported {
        device.autoFocusRangeRestriction = .near
      }
      if device.isExposureModeSupported(.continuousAutoExposure) {
        device.exposureMode = .continuousAutoExposure
      }
      device.unlockForConfiguration()
    } catch {
    }
  }

  private static func clampScanMaxDimension(_ raw: Int?) -> Int {
    guard let value = raw else { return defaultScanMaxDimension }
    return min(max(value, minScanMaxDimension), maxScanMaxDimension)
  }

  private static func extractCenterSquareLuma(
    from pixelBuffer: CVPixelBuffer,
    maxDimension: Int,
    cropPercent: Int
  ) -> S3nomiZeroizableLumaBuffer? {
    CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
    defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

    guard CVPixelBufferGetPlaneCount(pixelBuffer) >= 1 else { return nil }
    let srcW = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
    let srcH = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
    let bytesPerRow = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
    guard srcW > 0, srcH > 0, bytesPerRow >= srcW,
          let baseAddress = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0) else {
      return nil
    }

    let clampedPct = min(max(cropPercent, 1), 100)
    let cropSide = max(1, (min(srcW, srcH) * clampedPct) / 100)
    let cropX = (srcW - cropSide) / 2
    let cropY = (srcH - cropSide) / 2
    let outSide = min(cropSide, maxDimension)
    let pixelCount = outSide * outSide
    guard let storage = NSMutableData(length: pixelCount) else { return nil }
    let dstPtr = storage.mutableBytes.assumingMemoryBound(to: UInt8.self)

    let planePtr = baseAddress.assumingMemoryBound(to: UInt8.self)
    var hasNonZero = false
    if outSide == cropSide {
      for dy in 0..<cropSide {
        let srcRow = planePtr.advanced(by: (cropY + dy) * bytesPerRow + cropX)
        let dstOffset = dy * outSide
        for dx in 0..<cropSide {
          let v = srcRow[dx]
          if v != 0 { hasNonZero = true }
          dstPtr[dstOffset + dx] = v
        }
      }
    } else {
      for oy in 0..<outSide {
        let sy0 = (oy * cropSide) / outSide
        let sy1 = max(sy0 + 1, ((oy + 1) * cropSide) / outSide)
        let dstOffset = oy * outSide
        for ox in 0..<outSide {
          let sx0 = (ox * cropSide) / outSide
          let sx1 = max(sx0 + 1, ((ox + 1) * cropSide) / outSide)
          var sum = 0
          var count = 0
          for sy in sy0..<sy1 {
            let srcRow = planePtr.advanced(by: (cropY + sy) * bytesPerRow + cropX)
            for sx in sx0..<sx1 {
              sum += Int(srcRow[sx])
              count += 1
            }
          }
          let avg = count > 0 ? UInt8(sum / count) : 0
          if avg != 0 { hasNonZero = true }
          dstPtr[dstOffset + ox] = avg
        }
      }
    }
    return S3nomiZeroizableLumaBuffer(
      storage: storage,
      width: outSide,
      height: outSide,
      hasNonZero: hasNonZero
    )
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

/// Full-screen high-contrast iOS live QR viewfinder + aiming reticule controller.
private final class S3nomiQrScannerViewController: UIViewController {
  private let previewLayer: AVCaptureVideoPreviewLayer
  private let scrimLayer = CAShapeLayer()
  private let bracketOutlineLayer = CAShapeLayer()
  private let bracketLayer = CAShapeLayer()
  private let guideOutlineLayer = CAShapeLayer()
  private let guideLayer = CAShapeLayer()
  private let captionContainer = UIView()
  private let captionLabel = UILabel()
  private let cancelButton = UIButton(type: .system)
  private let torchButton = UIButton(type: .system)
  private let hasTorch: Bool
  private let strings: S3nomiQrScannerStrings
  private let onCancel: () -> Void
  private let onToggleTorch: (Bool) -> Bool
  private var torchEnabled: Bool = false

  init(
    captureSession: AVCaptureSession,
    hasTorch: Bool,
    strings: S3nomiQrScannerStrings = .defaults,
    onCancel: @escaping () -> Void,
    onToggleTorch: @escaping (Bool) -> Bool
  ) {
    self.previewLayer = AVCaptureVideoPreviewLayer(session: captureSession)
    self.hasTorch = hasTorch
    self.strings = strings
    self.onCancel = onCancel
    self.onToggleTorch = onToggleTorch
    super.init(nibName: nil, bundle: nil)
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) {
    fatalError("init(coder:) is not supported")
  }

  override var preferredStatusBarStyle: UIStatusBarStyle {
    return .lightContent
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black

    previewLayer.videoGravity = .resizeAspectFill
    view.layer.addSublayer(previewLayer)

    scrimLayer.fillRule = .evenOdd
    scrimLayer.fillColor = UIColor.black.withAlphaComponent(0.62).cgColor
    view.layer.addSublayer(scrimLayer)

    guideOutlineLayer.fillColor = UIColor.clear.cgColor
    guideOutlineLayer.strokeColor = UIColor.black.withAlphaComponent(0.55).cgColor
    guideOutlineLayer.lineWidth = 3.0
    guideOutlineLayer.lineCap = .round
    view.layer.addSublayer(guideOutlineLayer)

    guideLayer.fillColor = UIColor.clear.cgColor
    guideLayer.strokeColor = UIColor.white.withAlphaComponent(0.68).cgColor
    guideLayer.lineWidth = 1.25
    guideLayer.lineCap = .round
    view.layer.addSublayer(guideLayer)

    bracketOutlineLayer.fillColor = UIColor.clear.cgColor
    bracketOutlineLayer.strokeColor = UIColor.black.withAlphaComponent(0.78).cgColor
    bracketOutlineLayer.lineWidth = 6.5
    bracketOutlineLayer.lineCap = .round
    bracketOutlineLayer.lineJoin = .round
    view.layer.addSublayer(bracketOutlineLayer)

    bracketLayer.fillColor = UIColor.clear.cgColor
    bracketLayer.strokeColor = UIColor.white.cgColor
    bracketLayer.lineWidth = 3.5
    bracketLayer.lineCap = .round
    bracketLayer.lineJoin = .round
    view.layer.addSublayer(bracketLayer)

    captionContainer.translatesAutoresizingMaskIntoConstraints = false
    captionContainer.backgroundColor = UIColor.black.withAlphaComponent(0.78)
    captionContainer.layer.cornerRadius = 20
    captionContainer.layer.borderWidth = 1.0
    captionContainer.layer.borderColor = UIColor.white.withAlphaComponent(0.55).cgColor

    captionLabel.translatesAutoresizingMaskIntoConstraints = false
    captionLabel.text = strings.promptText
    captionLabel.textColor = .white
    captionLabel.font = UIFont.preferredFont(forTextStyle: .callout)
    captionLabel.adjustsFontForContentSizeCategory = true
    captionLabel.textAlignment = .center
    captionLabel.numberOfLines = 0
    captionContainer.addSubview(captionLabel)
    view.addSubview(captionContainer)

    let buttonStack = UIStackView()
    buttonStack.translatesAutoresizingMaskIntoConstraints = false
    buttonStack.axis = .horizontal
    buttonStack.spacing = 16
    buttonStack.alignment = .center
    view.addSubview(buttonStack)

    let scaledButtonFont = UIFontMetrics(forTextStyle: .callout).scaledFont(
      for: UIFont.systemFont(ofSize: 16, weight: .semibold)
    )

    cancelButton.translatesAutoresizingMaskIntoConstraints = false
    cancelButton.setTitle("  \(strings.cancelLabel)  ", for: .normal)
    cancelButton.titleLabel?.font = scaledButtonFont
    cancelButton.titleLabel?.adjustsFontForContentSizeCategory = true
    cancelButton.titleLabel?.numberOfLines = 2
    cancelButton.titleLabel?.textAlignment = .center
    cancelButton.titleLabel?.lineBreakMode = .byWordWrapping
    cancelButton.accessibilityLabel = strings.cancelSemanticLabel
    cancelButton.layer.cornerRadius = 24
    cancelButton.layer.borderWidth = 1.5
    applyButtonStyle(cancelButton, active: false)
    cancelButton.addTarget(self, action: #selector(handleCancelTapped), for: .touchUpInside)
    buttonStack.addArrangedSubview(cancelButton)

    let cancelMinWidth = cancelButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 104)
    cancelMinWidth.priority = .defaultHigh

    var constraints: [NSLayoutConstraint] = [
      captionContainer.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 20),
      captionContainer.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      captionContainer.leadingAnchor.constraint(greaterThanOrEqualTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 20),
      captionContainer.trailingAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -20),
      captionLabel.topAnchor.constraint(equalTo: captionContainer.topAnchor, constant: 10),
      captionLabel.bottomAnchor.constraint(equalTo: captionContainer.bottomAnchor, constant: -10),
      captionLabel.leadingAnchor.constraint(equalTo: captionContainer.leadingAnchor, constant: 18),
      captionLabel.trailingAnchor.constraint(equalTo: captionContainer.trailingAnchor, constant: -18),
      buttonStack.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -28),
      buttonStack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      buttonStack.leadingAnchor.constraint(greaterThanOrEqualTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 16),
      buttonStack.trailingAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
      cancelButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 48),
      cancelMinWidth,
    ]

    if hasTorch {
      torchButton.translatesAutoresizingMaskIntoConstraints = false
      torchButton.setTitle("  \(strings.flashOffLabel)  ", for: .normal)
      torchButton.titleLabel?.font = scaledButtonFont
      torchButton.titleLabel?.adjustsFontForContentSizeCategory = true
      torchButton.titleLabel?.numberOfLines = 2
      torchButton.titleLabel?.textAlignment = .center
      torchButton.titleLabel?.lineBreakMode = .byWordWrapping
      torchButton.accessibilityLabel = strings.turnFlashOnSemanticLabel
      torchButton.layer.cornerRadius = 24
      torchButton.layer.borderWidth = 1.5
      applyButtonStyle(torchButton, active: false)
      torchButton.addTarget(self, action: #selector(handleTorchTapped), for: .touchUpInside)
      buttonStack.addArrangedSubview(torchButton)
      let torchMinWidth = torchButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 104)
      torchMinWidth.priority = .defaultHigh
      constraints.append(torchButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 48))
      constraints.append(torchMinWidth)
    }

    NSLayoutConstraint.activate(constraints)
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    let bounds = view.bounds
    CATransaction.begin()
    CATransaction.setDisableActions(true)
    previewLayer.frame = bounds
    updatePreviewRotation()
    updateReticulePaths(in: bounds)
    CATransaction.commit()
  }

  private func updatePreviewRotation() {
    guard let connection = previewLayer.connection else { return }
    let orientation = currentInterfaceOrientation()
    if #available(iOS 17.0, *) {
      let angle: CGFloat
      switch orientation {
      case .landscapeRight:
        angle = 0
      case .landscapeLeft:
        angle = 180
      case .portraitUpsideDown:
        angle = 270
      default:
        angle = 90
      }
      if connection.isVideoRotationAngleSupported(angle) {
        connection.videoRotationAngle = angle
      }
    } else if connection.isVideoOrientationSupported {
      switch orientation {
      case .landscapeRight:
        connection.videoOrientation = .landscapeRight
      case .landscapeLeft:
        connection.videoOrientation = .landscapeLeft
      case .portraitUpsideDown:
        connection.videoOrientation = .portraitUpsideDown
      default:
        connection.videoOrientation = .portrait
      }
    }
  }

  private func currentInterfaceOrientation() -> UIInterfaceOrientation {
    return view.window?.windowScene?.interfaceOrientation ?? .portrait
  }

  private func updateReticulePaths(in bounds: CGRect) {
    guard bounds.width > 0, bounds.height > 0 else { return }
    let side = min(bounds.width, bounds.height) * 0.74
    let left = (bounds.width - side) / 2.0
    let top = (bounds.height - side) / 2.0
    let right = left + side
    let bottom = top + side
    let cornerRadius: CGFloat = 16.0
    let cutout = CGRect(x: left, y: top, width: side, height: side)

    let scrimPath = CGMutablePath()
    scrimPath.addRect(bounds)
    scrimPath.addRoundedRect(in: cutout, cornerWidth: cornerRadius, cornerHeight: cornerRadius)
    scrimLayer.frame = bounds
    scrimLayer.path = scrimPath

    let guideInset = side * 0.12
    let midY = (top + bottom) / 2.0
    let guidePath = CGMutablePath()
    guidePath.move(to: CGPoint(x: left + guideInset, y: midY))
    guidePath.addLine(to: CGPoint(x: right - guideInset, y: midY))
    guideOutlineLayer.frame = bounds
    guideOutlineLayer.path = guidePath
    guideLayer.frame = bounds
    guideLayer.path = guidePath

    let arm = min(34.0, side * 0.22)
    let brackets = CGMutablePath()
    // Top-left
    brackets.move(to: CGPoint(x: left, y: top + arm))
    brackets.addLine(to: CGPoint(x: left, y: top + cornerRadius))
    brackets.addQuadCurve(to: CGPoint(x: left + cornerRadius, y: top), control: CGPoint(x: left, y: top))
    brackets.addLine(to: CGPoint(x: left + arm, y: top))
    // Top-right
    brackets.move(to: CGPoint(x: right - arm, y: top))
    brackets.addLine(to: CGPoint(x: right - cornerRadius, y: top))
    brackets.addQuadCurve(to: CGPoint(x: right, y: top + cornerRadius), control: CGPoint(x: right, y: top))
    brackets.addLine(to: CGPoint(x: right, y: top + arm))
    // Bottom-right
    brackets.move(to: CGPoint(x: right, y: bottom - arm))
    brackets.addLine(to: CGPoint(x: right, y: bottom - cornerRadius))
    brackets.addQuadCurve(to: CGPoint(x: right - cornerRadius, y: bottom), control: CGPoint(x: right, y: bottom))
    brackets.addLine(to: CGPoint(x: right - arm, y: bottom))
    // Bottom-left
    brackets.move(to: CGPoint(x: left + arm, y: bottom))
    brackets.addLine(to: CGPoint(x: left + cornerRadius, y: bottom))
    brackets.addQuadCurve(to: CGPoint(x: left, y: bottom - cornerRadius), control: CGPoint(x: left, y: bottom))
    brackets.addLine(to: CGPoint(x: left, y: bottom - arm))

    bracketOutlineLayer.frame = bounds
    bracketOutlineLayer.path = brackets
    bracketLayer.frame = bounds
    bracketLayer.path = brackets
  }

  private func applyButtonStyle(_ button: UIButton, active: Bool) {
    if active {
      button.backgroundColor = .white
      button.setTitleColor(.black, for: .normal)
      button.layer.borderColor = UIColor.white.cgColor
    } else {
      button.backgroundColor = UIColor.black.withAlphaComponent(0.84)
      button.setTitleColor(.white, for: .normal)
      button.layer.borderColor = UIColor.white.cgColor
    }
  }

  @objc private func handleCancelTapped() {
    onCancel()
  }

  @objc private func handleTorchTapped() {
    let next = !torchEnabled
    torchEnabled = onToggleTorch(next)
    torchButton.setTitle(
      torchEnabled ? "  \(strings.flashOnLabel)  " : "  \(strings.flashOffLabel)  ",
      for: .normal
    )
    torchButton.accessibilityLabel =
      torchEnabled ? strings.turnFlashOffSemanticLabel : strings.turnFlashOnSemanticLabel
    applyButtonStyle(torchButton, active: torchEnabled)
  }
}

/// Localized UI labels for the native iOS live QR scanner overlay.
private struct S3nomiQrScannerStrings {
  let promptText: String
  let cancelLabel: String
  let cancelSemanticLabel: String
  let flashOffLabel: String
  let flashOnLabel: String
  let turnFlashOnSemanticLabel: String
  let turnFlashOffSemanticLabel: String

  static let defaults = S3nomiQrScannerStrings(
    promptText: "Align QR code inside frame",
    cancelLabel: "Cancel",
    cancelSemanticLabel: "Cancel QR scan",
    flashOffLabel: "Flash Off",
    flashOnLabel: "Flash On",
    turnFlashOnSemanticLabel: "Turn flash on",
    turnFlashOffSemanticLabel: "Turn flash off"
  )

  static func fromArgs(_ args: [String: Any]?) -> S3nomiQrScannerStrings {
    return S3nomiQrScannerStrings(
      promptText: sanitize(args?["promptText"], fallback: defaults.promptText),
      cancelLabel: sanitize(args?["cancelLabel"], fallback: defaults.cancelLabel),
      cancelSemanticLabel: sanitize(args?["cancelSemanticLabel"], fallback: defaults.cancelSemanticLabel),
      flashOffLabel: sanitize(args?["flashOffLabel"], fallback: defaults.flashOffLabel),
      flashOnLabel: sanitize(args?["flashOnLabel"], fallback: defaults.flashOnLabel),
      turnFlashOnSemanticLabel: sanitize(
        args?["turnFlashOnSemanticLabel"],
        fallback: defaults.turnFlashOnSemanticLabel
      ),
      turnFlashOffSemanticLabel: sanitize(
        args?["turnFlashOffSemanticLabel"],
        fallback: defaults.turnFlashOffSemanticLabel
      )
    )
  }

  private static func sanitize(_ raw: Any?, fallback: String) -> String {
    guard let s = raw as? String else { return fallback }
    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return fallback }
    return String(trimmed.prefix(160))
  }
}

/// Reference-backed mutable luminance buffer whose underlying bytes can be scrubbed
/// in place with `memset` without Swift `Data` copy-on-write duplication.
private final class S3nomiZeroizableLumaBuffer {
  private let storage: NSMutableData
  private let lock = NSLock()
  private var scrubbed: Bool = false
  let width: Int
  let height: Int
  let hasNonZero: Bool

  init(storage: NSMutableData, width: Int, height: Int, hasNonZero: Bool) {
    self.storage = storage
    self.width = width
    self.height = height
    self.hasNonZero = hasNonZero
  }

  deinit {
    scrub()
  }

  func makeFlutterTypedData() -> FlutterStandardTypedData {
    let rawData = Data(
      bytesNoCopy: storage.mutableBytes,
      count: storage.length,
      deallocator: .none
    )
    return FlutterStandardTypedData(bytes: rawData)
  }

  func scrub() {
    lock.lock()
    if scrubbed {
      lock.unlock()
      return
    }
    scrubbed = true
    lock.unlock()
    if storage.length > 0 {
      memset(storage.mutableBytes, 0, storage.length)
    }
  }
}
