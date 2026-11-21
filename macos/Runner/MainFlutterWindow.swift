import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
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
    let channel = FlutterMethodChannel(
      name: "com.autonomi.s3nomi/apple_storage",
      binaryMessenger: controller.engine.binaryMessenger
    )
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "getAppDownloadsDir":
        if let url = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first {
          let resolved = url.resolvingSymlinksInPath()
          try? FileManager.default.createDirectory(
            at: resolved,
            withIntermediateDirectories: true,
            attributes: nil
          )
          result(resolved.path)
        } else {
          result(nil)
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.appleStorageChannel = channel
  }
}
