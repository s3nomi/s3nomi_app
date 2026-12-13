import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private let ioQueue = DispatchQueue(label: "com.s3nomi.app.macos_storage_io", qos: .userInitiated)
  private lazy var keychainHandler = S3nomiKeychainHandler(queue: ioQueue)
  private var appleStorageChannel: FlutterMethodChannel?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    configureAppleStorageChannel(controller: flutterViewController)

    super.awakeFromNib()
  }

  private func configureAppleStorageChannel(controller: FlutterViewController) {
    let ioQueue = self.ioQueue
    let keychainHandler = self.keychainHandler
    let channel = FlutterMethodChannel(
      name: "com.s3nomi.app/apple_storage",
      binaryMessenger: controller.engine.binaryMessenger
    )
    channel.setMethodCallHandler { call, result in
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
      case "keychainWrite":
        keychainHandler.write(args: args, result: result)
      case "keychainRead":
        keychainHandler.read(args: args, result: result)
      case "keychainDelete":
        keychainHandler.delete(args: args, result: result)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.appleStorageChannel = channel
  }

  static func resolveCanonicalDownloadsURL(
    _ url: URL,
    fileManager: FileManager = .default
  ) -> URL {
    let resolved = url.resolvingSymlinksInPath()
    try? fileManager.createDirectory(
      at: resolved,
      withIntermediateDirectories: true,
      attributes: nil
    )
    return resolved
  }

  static func withSecurityScopedDirectory<T>(
    _ url: URL,
    startAccess: (URL) -> Bool = { $0.startAccessingSecurityScopedResource() },
    stopAccess: (URL) -> Void = { $0.stopAccessingSecurityScopedResource() },
    operation: (URL) throws -> T
  ) rethrows -> T {
    let resolved = url.resolvingSymlinksInPath()
    let hasScope = startAccess(resolved)
    defer {
      if hasScope {
        stopAccess(resolved)
      }
    }
    return try operation(resolved)
  }
}
