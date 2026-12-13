import Foundation
import Security
#if os(iOS)
import Flutter
#elseif os(macOS)
import FlutterMacOS
#endif

protocol S3nomiKeychainStore {
  func delete(_ query: CFDictionary) -> OSStatus
}

struct SecurityFrameworkKeychainStore: S3nomiKeychainStore {
  func delete(_ query: CFDictionary) -> OSStatus {
    SecItemDelete(query)
  }
}

/// Wipe-only legacy Darwin Keychain scrubber shared between iOS (`AppDelegate.swift`)
/// and macOS (`MainFlutterWindow.swift`) over `com.s3nomi.app/apple_storage` (`33.1`).
///
/// Never stores or reads back OS Keychain secrets; always scrubs legacy items via `SecItemDelete`.
final class S3nomiKeychainHandler {
  static let defaultService = "com.s3nomi.app.keychain"

  let service: String
  let queue: DispatchQueue
  private let store: S3nomiKeychainStore

  init(
    service: String = S3nomiKeychainHandler.defaultService,
    queue: DispatchQueue = DispatchQueue(
      label: "com.s3nomi.app.keychain_io",
      qos: .userInitiated
    ),
    store: S3nomiKeychainStore = SecurityFrameworkKeychainStore()
  ) {
    self.service = service
    self.queue = queue
    self.store = store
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
          !account.isEmpty
    else {
      result(FlutterError(code: "invalid_args", message: "Missing account", details: nil))
      return
    }
    let service = self.service
    let store = self.store
    queue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      _ = store.delete(query as CFDictionary)
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "keychain_storage_disabled",
            message: "OS Keychain secret storage is disabled",
            details: nil
          )
        )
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
    let store = self.store
    queue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      _ = store.delete(query as CFDictionary)
      DispatchQueue.main.async {
        result(nil)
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
    let store = self.store
    queue.async {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      let status = store.delete(query as CFDictionary)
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
