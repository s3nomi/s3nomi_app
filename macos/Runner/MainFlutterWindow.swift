import AVFoundation
import Cocoa
import CoreMedia
import CoreVideo
import Darwin
import FlutterMacOS; import QuartzCore

class MainFlutterWindow: NSWindow {
  private let ioQueue = DispatchQueue(label: "com.s3nomi.app.macos_storage_io", qos: .userInitiated)
  private var appleStorageChannel: FlutterMethodChannel?
  private var qrCameraBridge: S3nomiMacQrCameraBridge?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    configureAppleStorageChannel(controller: flutterViewController)
    configureQrCameraChannel(controller: flutterViewController)

    super.awakeFromNib()
  }

  private func configureQrCameraChannel(controller: FlutterViewController) {
    self.qrCameraBridge = S3nomiMacQrCameraBridge(
      binaryMessenger: controller.engine.binaryMessenger, parentWindow: self
    )
  }

  private func configureAppleStorageChannel(controller: FlutterViewController) {
    let ioQueue = self.ioQueue
    let channel = FlutterMethodChannel(
      name: "com.s3nomi.app/apple_storage",
      binaryMessenger: controller.engine.binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      let args = (call.arguments as? [String: Any]) ?? [:]
      switch call.method {
      case "getAppDownloadsDir":
        ioQueue.async {
          if let url = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first {
            let resolvedPath = Self.resolveCanonicalDownloadsURL(url).path
            DispatchQueue.main.async {
              result(resolvedPath)
            }
          } else {
            DispatchQueue.main.async {
              result(nil)
            }
          }
        }
      case "setSecretScreenProtection":
        let enabled = (args["enabled"] as? Bool) ?? false
        let applyWindowSharing = { [weak self] in
          self?.sharingType = enabled ? .none : .readOnly
          result(true)
        }
        if Thread.isMainThread {
          applyWindowSharing()
        } else {
          DispatchQueue.main.async(execute: applyWindowSharing)
        }
      case "excludePathFromBackup":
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
          let resolved = URL(fileURLWithPath: rawPath).resolvingSymlinksInPath()
          let ok = Self.excludeURLFromBackup(resolved)
          DispatchQueue.main.async {
            result(ok)
          }
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.appleStorageChannel = channel
  }

  /// Resolves symlinks via the deepest existing ancestor (`FileManager.fileExists`) so
  /// non-existent trailing components canonicalize identically to existing paths on macOS.
  static func resolveCanonicalURL(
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

  static func resolveCanonicalDownloadsURL(
    _ url: URL,
    fileManager: FileManager = .default
  ) -> URL {
    let preResolved = resolveCanonicalURL(url, fileManager: fileManager)
    try? fileManager.createDirectory(
      at: preResolved,
      withIntermediateDirectories: true,
      attributes: nil
    )
    return resolveCanonicalURL(preResolved, fileManager: fileManager)
  }

  @discardableResult
  static func excludeURLFromBackup(_ url: URL) -> Bool {
    var targetURL = resolveCanonicalURL(url)
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    do {
      try targetURL.setResourceValues(resourceValues)
      return true
    } catch {
      return false
    }
  }

  static func withSecurityScopedDirectory<T>(
    _ url: URL,
    startAccess: (URL) -> Bool = { $0.startAccessingSecurityScopedResource() },
    stopAccess: (URL) -> Void = { $0.stopAccessingSecurityScopedResource() },
    operation: (URL) throws -> T
  ) rethrows -> T {
    let resolved = resolveCanonicalURL(url)
    let hasScope = startAccess(resolved)
    defer {
      if hasScope {
        stopAccess(resolved)
      }
    }
    return try operation(resolved)
  }
}

/// Native macOS QR camera bridge over `com.s3nomi.app/qr_camera`.
///
/// Supports both the live in-app viewfinder + aiming reticule sheet
/// (`startQrScanSession` / `stopQrScanSession` with streaming `onQrLumaFrame`
/// and `onQrScanClosed` callbacks) and legacy single-frame `captureQrLumaFrame`.
final class S3nomiMacQrCameraBridge: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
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
  private weak var parentWindow: NSWindow?
  private let sessionControlQueue = DispatchQueue(
    label: "com.s3nomi.app.macos_qr_camera_control",
    qos: .userInitiated
  )
  private let videoOutputQueue = DispatchQueue(
    label: "com.s3nomi.app.macos_qr_camera_output",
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
  private var liveSessionStrings: S3nomiMacQrScannerStrings = .defaults
  private var liveSessionStartedAt: CFAbsoluteTime = 0
  private var liveFrameInFlight: Bool = false
  private var liveClosedEmitted: Bool = false
  private var sheetWindow: NSWindow?
  private var sheetCloseObserver: NSObjectProtocol?
  private var runtimeErrorObserver: NSObjectProtocol?

  private var captureSession: AVCaptureSession?
  private var videoOutput: AVCaptureVideoDataOutput?

  init(binaryMessenger: FlutterBinaryMessenger, parentWindow: NSWindow? = nil) {
    self.parentWindow = parentWindow
    self.channel = FlutterMethodChannel(
      name: Self.channelName,
      binaryMessenger: binaryMessenger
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
    let sheet = sheetWindow
    let closeObs = sheetCloseObserver
    sheetWindow = nil
    sheetCloseObserver = nil
    let errObs = runtimeErrorObserver
    runtimeErrorObserver = nil
    let session = captureSession
    let output = videoOutput
    captureSession = nil
    videoOutput = nil

    if let obs = closeObs {
      NotificationCenter.default.removeObserver(obs)
    }
    if let obs = errObs {
      NotificationCenter.default.removeObserver(obs)
    }
    output?.setSampleBufferDelegate(nil, queue: nil)
    sessionControlQueue.async {
      if let session = session, session.isRunning {
        session.stopRunning()
      }
    }
    DispatchQueue.main.async {
      if let sheet = sheet {
        if let host = sheet.sheetParent ?? NSApp.keyWindow ?? NSApp.mainWindow {
          host.endSheet(sheet)
        }
        sheet.orderOut(nil)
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

  // MARK: - Live Viewfinder Sheet Session

  private func handleStartScanSession(call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any]
    let rawMax = (args?["maxDimension"] as? NSNumber)?.intValue
    let clampedMax = Self.clampScanMaxDimension(rawMax)
    let scannerStrings = S3nomiMacQrScannerStrings.fromArgs(args)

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

      guard let captureDevice = AVCaptureDevice.default(for: .video) else {
        self.failLiveSessionStart(
          sessionId: sessionId,
          code: "camera_unavailable",
          message: "No video camera is available on this Mac."
        )
        return
      }

      do {
        Self.configureDeviceForQr(captureDevice)
        let input = try AVCaptureDeviceInput(device: captureDevice)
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
        self.captureSession = session
        self.videoOutput = output
        self.runtimeErrorObserver = observer
        self.stateLock.unlock()

        DispatchQueue.main.async { [weak self] in
          self?.presentScannerSheet(sessionId: sessionId, session: session)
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

  private func presentScannerSheet(sessionId: UInt64, session: AVCaptureSession) {
    stateLock.lock()
    let stillValid = isLiveSessionActive && activeSessionId == sessionId
    stateLock.unlock()
    guard stillValid else { return }

    guard let hostWindow = parentWindow ?? NSApp.keyWindow ?? NSApp.mainWindow else {
      failLiveSessionStart(
        sessionId: sessionId,
        code: "camera_unavailable",
        message: "Unable to locate an active window to present the QR scanner sheet."
      )
      return
    }

    let contentSize = NSSize(width: 560, height: 480)
    let sheet = NSWindow(
      contentRect: NSRect(origin: .zero, size: contentSize),
      styleMask: [.titled],
      backing: .buffered,
      defer: false
    )
    sheet.isReleasedWhenClosed = false
    sheet.titleVisibility = .hidden
    sheet.titlebarAppearsTransparent = true
    sheet.backgroundColor = .black

    stateLock.lock()
    let uiStrings = liveSessionStrings
    stateLock.unlock()
    let scannerView = S3nomiMacQrScannerView(
      frame: NSRect(origin: .zero, size: contentSize),
      captureSession: session,
      strings: uiStrings,
      onCancel: { [weak self] in
        self?.stopLiveSessionIfMatch(
          sessionId: sessionId,
          emitClosed: true,
          reason: "cancelled",
          message: nil
        )
      }
    )
    scannerView.autoresizingMask = [.width, .height]
    sheet.contentView = scannerView

    let closeObserver = NotificationCenter.default.addObserver(
      forName: NSWindow.willCloseNotification,
      object: sheet,
      queue: .main
    ) { [weak self] _ in
      self?.stopLiveSessionIfMatch(
        sessionId: sessionId,
        emitClosed: true,
        reason: "cancelled",
        message: nil
      )
    }

    stateLock.lock()
    guard isLiveSessionActive && activeSessionId == sessionId else {
      stateLock.unlock()
      NotificationCenter.default.removeObserver(closeObserver)
      return
    }
    sheetWindow = sheet
    sheetCloseObserver = closeObserver
    liveSessionStarted = true
    liveSessionStartedAt = CFAbsoluteTimeGetCurrent()
    let startCb = liveSessionStartResult
    liveSessionStartResult = nil
    stateLock.unlock()

    hostWindow.beginSheet(sheet, completionHandler: nil)
    sessionControlQueue.async { [weak self] in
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
    let sheet = sheetWindow
    let closeObs = sheetCloseObserver
    sheetWindow = nil
    sheetCloseObserver = nil
    stateLock.unlock()

    stopAndReleaseSession()
    DispatchQueue.main.async { [weak self] in
      if let obs = closeObs {
        NotificationCenter.default.removeObserver(obs)
      }
      if let sheet = sheet {
        self?.dismissSheet(sheet)
      }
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
    let sheet = sheetWindow
    let closeObs = sheetCloseObserver
    sheetWindow = nil
    sheetCloseObserver = nil
    stateLock.unlock()

    stopAndReleaseSession()
    DispatchQueue.main.async { [weak self] in
      if let obs = closeObs {
        NotificationCenter.default.removeObserver(obs)
      }
      if let sheet = sheet {
        self?.dismissSheet(sheet)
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

  private func dismissSheet(_ sheet: NSWindow) {
    if let host = sheet.sheetParent ?? parentWindow ?? NSApp.keyWindow ?? NSApp.mainWindow {
      host.endSheet(sheet)
    }
    sheet.orderOut(nil)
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

    guard let captureDevice = AVCaptureDevice.default(for: .video) else {
      finishPendingWithError(
        code: "camera_unavailable",
        message: "No video camera is available on this Mac."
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
    let session = captureSession
    let output = videoOutput
    let timeout = timeoutWorkItem
    let observer = runtimeErrorObserver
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
    sessionControlQueue.async {
      if let session = session, session.isRunning {
        session.stopRunning()
      }
    }
  }

  private static func configureDeviceForQr(_ device: AVCaptureDevice) {
    do {
      try device.lockForConfiguration()
      if device.isFocusModeSupported(.continuousAutoFocus) {
        device.focusMode = .continuousAutoFocus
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

/// Layer-backed macOS live QR viewfinder + aiming reticule view presented in an `NSWindow` sheet.
private final class S3nomiMacQrScannerView: NSView {
  private let previewLayer: AVCaptureVideoPreviewLayer
  private let scrimLayer = CAShapeLayer()
  private let guideOutlineLayer = CAShapeLayer()
  private let guideLayer = CAShapeLayer()
  private let bracketOutlineLayer = CAShapeLayer()
  private let bracketLayer = CAShapeLayer()
  private let captionContainer = NSView()
  private let captionLabel: NSTextField
  private let cancelButton: NSButton
  private let strings: S3nomiMacQrScannerStrings
  private let onCancel: () -> Void

  init(
    frame frameRect: NSRect,
    captureSession: AVCaptureSession,
    strings: S3nomiMacQrScannerStrings = .defaults,
    onCancel: @escaping () -> Void
  ) {
    self.previewLayer = AVCaptureVideoPreviewLayer(session: captureSession)
    self.strings = strings
    self.captionLabel = NSTextField(labelWithString: strings.promptText)
    self.cancelButton = NSButton(title: strings.cancelLabel, target: nil, action: nil)
    self.onCancel = onCancel
    super.init(frame: frameRect)
    setupViews()
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) {
    fatalError("init(coder:) is not supported")
  }

  private func setupViews() {
    wantsLayer = true
    layer?.backgroundColor = NSColor.black.cgColor
    layer?.masksToBounds = true

    previewLayer.videoGravity = .resizeAspectFill
    layer?.addSublayer(previewLayer)
    applyVisualMirroringIfSupported()

    scrimLayer.fillRule = .evenOdd
    scrimLayer.fillColor = NSColor.black.withAlphaComponent(0.62).cgColor
    layer?.addSublayer(scrimLayer)

    guideOutlineLayer.fillColor = NSColor.clear.cgColor
    guideOutlineLayer.strokeColor = NSColor.black.withAlphaComponent(0.55).cgColor
    guideOutlineLayer.lineWidth = 3.0
    guideOutlineLayer.lineCap = .round
    layer?.addSublayer(guideOutlineLayer)

    guideLayer.fillColor = NSColor.clear.cgColor
    guideLayer.strokeColor = NSColor.white.withAlphaComponent(0.68).cgColor
    guideLayer.lineWidth = 1.25
    guideLayer.lineCap = .round
    layer?.addSublayer(guideLayer)

    bracketOutlineLayer.fillColor = NSColor.clear.cgColor
    bracketOutlineLayer.strokeColor = NSColor.black.withAlphaComponent(0.78).cgColor
    bracketOutlineLayer.lineWidth = 6.5
    bracketOutlineLayer.lineCap = .round
    bracketOutlineLayer.lineJoin = .round
    layer?.addSublayer(bracketOutlineLayer)

    bracketLayer.fillColor = NSColor.clear.cgColor
    bracketLayer.strokeColor = NSColor.white.cgColor
    bracketLayer.lineWidth = 3.5
    bracketLayer.lineCap = .round
    bracketLayer.lineJoin = .round
    layer?.addSublayer(bracketLayer)

    captionContainer.translatesAutoresizingMaskIntoConstraints = false
    captionContainer.wantsLayer = true
    captionContainer.layer?.backgroundColor = NSColor.black.withAlphaComponent(0.80).cgColor
    captionContainer.layer?.cornerRadius = 16
    captionContainer.layer?.borderWidth = 1.0
    captionContainer.layer?.borderColor = NSColor.white.withAlphaComponent(0.55).cgColor

    captionLabel.translatesAutoresizingMaskIntoConstraints = false
    captionLabel.textColor = .white
    captionLabel.font = NSFont.systemFont(ofSize: 14, weight: .medium)
    captionLabel.alignment = .center
    captionLabel.lineBreakMode = .byWordWrapping
    captionLabel.maximumNumberOfLines = 0
    captionLabel.preferredMaxLayoutWidth = 460
    captionLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    captionContainer.addSubview(captionLabel)
    addSubview(captionContainer)

    cancelButton.translatesAutoresizingMaskIntoConstraints = false
    cancelButton.isBordered = false
    cancelButton.wantsLayer = true
    cancelButton.layer?.backgroundColor = NSColor.black.withAlphaComponent(0.84).cgColor
    cancelButton.layer?.cornerRadius = 24
    cancelButton.layer?.borderWidth = 1.5
    cancelButton.layer?.borderColor = NSColor.white.cgColor
    cancelButton.lineBreakMode = .byTruncatingTail
    cancelButton.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    cancelButton.attributedTitle = NSAttributedString(
      string: "   \(strings.cancelLabel)   ",
      attributes: [
        .foregroundColor: NSColor.white,
        .font: NSFont.systemFont(ofSize: 14, weight: .semibold),
      ]
    )
    cancelButton.keyEquivalent = "\u{1b}"
    cancelButton.target = self
    cancelButton.action = #selector(handleCancelTapped)
    cancelButton.setAccessibilityLabel(strings.cancelSemanticLabel)
    addSubview(cancelButton)

    NSLayoutConstraint.activate([
      captionContainer.topAnchor.constraint(equalTo: topAnchor, constant: 18),
      captionContainer.centerXAnchor.constraint(equalTo: centerXAnchor),
      captionContainer.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 24),
      captionContainer.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -24),
      captionLabel.topAnchor.constraint(equalTo: captionContainer.topAnchor, constant: 7),
      captionLabel.bottomAnchor.constraint(equalTo: captionContainer.bottomAnchor, constant: -7),
      captionLabel.leadingAnchor.constraint(equalTo: captionContainer.leadingAnchor, constant: 16),
      captionLabel.trailingAnchor.constraint(equalTo: captionContainer.trailingAnchor, constant: -16),
      cancelButton.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -20),
      cancelButton.centerXAnchor.constraint(equalTo: centerXAnchor),
      cancelButton.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 24),
      cancelButton.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -24),
      cancelButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 48),
      cancelButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 112),
    ])
  }

  override func layout() {
    super.layout()
    CATransaction.begin()
    CATransaction.setDisableActions(true)
    previewLayer.frame = bounds
    applyVisualMirroringIfSupported()
    updateReticulePaths(in: bounds)
    CATransaction.commit()
  }

  private func applyVisualMirroringIfSupported() {
    // Visually mirror only the preview layer for webcam comfort; never mirror the Y-plane buffer.
    if let connection = previewLayer.connection, connection.isVideoMirroringSupported {
      if connection.automaticallyAdjustsVideoMirroring {
        connection.automaticallyAdjustsVideoMirroring = false
      }
      if !connection.isVideoMirrored {
        connection.isVideoMirrored = true
      }
    }
  }

  private func updateReticulePaths(in bounds: CGRect) {
    guard bounds.width > 0, bounds.height > 0 else { return }
    let side = min(bounds.width, bounds.height) * 0.72
    let left = (bounds.width - side) / 2.0
    let top = (bounds.height - side) / 2.0
    let right = left + side
    let bottom = top + side
    let cornerRadius: CGFloat = 14.0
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

    let arm = min(30.0, side * 0.22)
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

  @objc private func handleCancelTapped() {
    onCancel()
  }
}

/// Localized UI labels for the native macOS live QR scanner sheet.
private struct S3nomiMacQrScannerStrings {
  let promptText: String
  let cancelLabel: String
  let cancelSemanticLabel: String

  static let defaults = S3nomiMacQrScannerStrings(
    promptText: "Align QR code inside frame",
    cancelLabel: "Cancel",
    cancelSemanticLabel: "Cancel QR scan"
  )

  static func fromArgs(_ args: [String: Any]?) -> S3nomiMacQrScannerStrings {
    return S3nomiMacQrScannerStrings(
      promptText: sanitize(args?["promptText"], fallback: defaults.promptText),
      cancelLabel: sanitize(args?["cancelLabel"], fallback: defaults.cancelLabel),
      cancelSemanticLabel: sanitize(args?["cancelSemanticLabel"], fallback: defaults.cancelSemanticLabel)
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
