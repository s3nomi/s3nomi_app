import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  private var deepLinkChannel: FlutterMethodChannel?
  private var pendingInitialDeepLink: String?
  private var isDeepLinkHandlerReady = false

  override func applicationDidFinishLaunching(_ notification: Notification) {
    if let controller = mainFlutterWindow?.contentViewController as? FlutterViewController {
      let channel = FlutterMethodChannel(
        name: "com.s3nomi.app/deep_link",
        binaryMessenger: controller.engine.binaryMessenger
      )
      channel.setMethodCallHandler { [weak self] call, result in
        if call.method == "consumeInitialDeepLink" {
          self?.isDeepLinkHandlerReady = true
          let uri = self?.pendingInitialDeepLink
          self?.pendingInitialDeepLink = nil
          result(uri)
        } else {
          result(FlutterMethodNotImplemented)
        }
      }
      self.deepLinkChannel = channel
    }
    super.applicationDidFinishLaunching(notification)
  }

  override func application(_ application: NSApplication, open urls: [URL]) {
    guard let url = urls.first(where: { $0.scheme?.lowercased() == "s3nomi" }) else {
      return
    }
    // Preserve #fragment intact and never log the URI.
    let raw = url.absoluteString
    if isDeepLinkHandlerReady, let channel = deepLinkChannel {
      channel.invokeMethod("onDeepLink", arguments: raw) { [weak self] response in
        guard let self = self else { return }
        let isNotImplemented: Bool
        if let resp = response {
          isNotImplemented = (resp as AnyObject) === (FlutterMethodNotImplemented as AnyObject)
        } else {
          isNotImplemented = false
        }
        if isNotImplemented || response is FlutterError {
          if isNotImplemented {
            self.isDeepLinkHandlerReady = false
          }
          if self.pendingInitialDeepLink == nil {
            self.pendingInitialDeepLink = raw
          }
        }
      }
    } else {
      pendingInitialDeepLink = raw
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
