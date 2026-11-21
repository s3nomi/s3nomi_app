import Cocoa
import FlutterMacOS
import Security

class MainFlutterWindow: NSWindow {
  private static let keychainService = "com.autonomi.s3nomi.keychain"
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
      let args = (call.arguments as? [String: Any]) ?? [:]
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
      case "keychainWrite":
        guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !account.isEmpty,
              let value = args["value"] as? String,
              let data = value.data(using: .utf8)
        else {
          result(FlutterError(code: "invalid_args", message: "Missing account or value", details: nil))
          return
        }
        let baseQuery: [String: Any] = [
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: Self.keychainService,
          kSecAttrAccount as String: account,
        ]
        var status = SecItemUpdate(
          baseQuery as CFDictionary,
          [kSecValueData as String: data] as CFDictionary
        )
        if status == errSecItemNotFound {
          var addQuery = baseQuery
          addQuery[kSecValueData as String] = data
          status = SecItemAdd(addQuery as CFDictionary, nil)
        }
        if status == errSecSuccess {
          result(true)
        } else {
          result(FlutterError(code: "keychain_write_failed", message: "Keychain OSStatus \(status)", details: nil))
        }
      case "keychainRead":
        guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !account.isEmpty
        else {
          result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
          return
        }
        let query: [String: Any] = [
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: Self.keychainService,
          kSecAttrAccount as String: account,
          kSecReturnData as String: true,
          kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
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
      case "keychainDelete":
        guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !account.isEmpty
        else {
          result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
          return
        }
        let query: [String: Any] = [
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: Self.keychainService,
          kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess {
          result(true)
        } else if status == errSecItemNotFound {
          result(false)
        } else {
          result(FlutterError(code: "keychain_delete_failed", message: "Keychain OSStatus \(status)", details: nil))
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.appleStorageChannel = channel
  }
}
