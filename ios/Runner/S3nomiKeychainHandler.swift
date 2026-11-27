import Foundation
import Security
#if os(iOS)
import Flutter
#elseif os(macOS)
import FlutterMacOS
#endif

/// Unified Darwin Keychain handler shared between iOS (`AppDelegate.swift`) and
/// macOS (`MainFlutterWindow.swift`) over `com.s3nomi.app/apple_storage`.
final class S3nomiKeychainHandler {
  static let defaultService = "com.s3nomi.app.keychain"

  let service: String
  let queue: DispatchQueue

  init(
    service: String = S3nomiKeychainHandler.defaultService,
    queue: DispatchQueue = DispatchQueue(
      label: "com.s3nomi.app.keychain_io",
      qos: .userInitiated
    )
  ) {
    self.service = service
    self.queue = queue
  }

  @discardableResult
  func handle(
    _ call: FlutterMethodCall,
    args: [String: Any],
    result: @escaping FlutterResult
  ) -> Bool {
    switch call.method {
    case "keychainWrite":
      write(args: args, result: result)
      return true
    case "keychainRead":
      read(args: args, result: result)
      return true
    case "keychainDelete":
      delete(args: args, result: result)
      return true
    default:
      return false
    }
  }

  func write(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty,
          let value = args["value"] as? String,
          let data = value.data(using: .utf8)
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account or value", details: nil))
      return
    }
    let service = self.service
    queue.async {
      let baseQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      // On iOS, bind items to this device unlocked after first boot.
      // On macOS, omit kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly because it
      // targets the Data Protection Keychain and fails with errSecMissingEntitlement (-34018)
      // on ad-hoc / --no-codesign builds without paid provisioning profiles.
      #if os(iOS)
      let updateAttrs: [String: Any] = [
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      #elseif os(macOS)
      let updateAttrs: [String: Any] = [
        kSecValueData as String: data,
      ]
      #else
      let updateAttrs: [String: Any] = [
        kSecValueData as String: data,
      ]
      #endif

      var status = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
      if status == errSecItemNotFound {
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        #if os(iOS)
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        #endif
        status = SecItemAdd(addQuery as CFDictionary, nil)
      }
      DispatchQueue.main.async {
        if status == errSecSuccess {
          result(true)
        } else {
          result(
            FlutterError(
              code: "keychain_write_failed",
              message: "Keychain OSStatus \(status)",
              details: nil
            )
          )
        }
      }
    }
  }

  func read(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
      return
    }
    let service = self.service
    queue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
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
          result(
            FlutterError(
              code: "keychain_read_failed",
              message: "Keychain OSStatus \(status)",
              details: nil
            )
          )
        }
      }
    }
  }

  func delete(args: [String: Any], result: @escaping FlutterResult) {
    guard let account = (args["account"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !account.isEmpty
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
      return
    }
    let service = self.service
    queue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      let status = SecItemDelete(query as CFDictionary)
      DispatchQueue.main.async {
        if status == errSecSuccess {
          result(true)
        } else if status == errSecItemNotFound {
          result(false)
        } else {
          result(
            FlutterError(
              code: "keychain_delete_failed",
              message: "Keychain OSStatus \(status)",
              details: nil
            )
          )
        }
      }
    }
  }
}
