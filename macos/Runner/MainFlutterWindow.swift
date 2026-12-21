import AVFoundation
import Cocoa
import CoreMedia
import CoreVideo
import Darwin
import FlutterMacOS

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
      binaryMessenger: controller.engine.binaryMessenger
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

/// On-demand single-frame macOS QR luminance camera bridge over `com.s3nomi.app/qr_camera`.
final class S3nomiMacQrCameraBridge: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
  static let channelName = "com.s3nomi.app/qr_camera"
  static let methodCaptureQrLumaFrame = "captureQrLumaFrame"
  static let maxLumaDimension = 1024

  private let channel: FlutterMethodChannel
  private let sessionControlQueue = DispatchQueue(
    label: "com.s3nomi.app.macos_qr_camera_control",
    qos: .userInitiated
  )
  private let videoOutputQueue = DispatchQueue(
    label: "com.s3nomi.app.macos_qr_camera_output",
    qos: .userInitiated
  )
  private let stateLock = NSLock()

  private var pendingResult: FlutterResult?
  private var frameHandled: Bool = false
  private var warmupFramesSkipped: Int = 0
  private var captureSession: AVCaptureSession?
  private var videoOutput: AVCaptureVideoDataOutput?
  private var timeoutWorkItem: DispatchWorkItem?

  init(binaryMessenger: FlutterBinaryMessenger) {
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

    guard let captureDevice = AVCaptureDevice.default(for: .video) else {
      finishPendingWithError(
        code: "camera_unavailable",
        message: "No video camera is available on this Mac."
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
