import Cocoa
import FlutterMacOS
import Foundation
import Security
import XCTest
@testable import s3nomi_app

final class RunnerTests: XCTestCase {
  private var testService: String!
  private var fakeStore: FakeKeychainStore!
  private var handler: S3nomiKeychainHandler!

  override func setUp() {
    super.setUp()
    testService = "com.s3nomi.app.keychain.tests.\(UUID().uuidString)"
    fakeStore = FakeKeychainStore()
    handler = S3nomiKeychainHandler(service: testService, store: fakeStore)
  }

  override func tearDown() {
    handler = nil
    fakeStore = nil
    testService = nil
    super.tearDown()
  }

  func testKeychainWriteReadOverwriteAndDeleteRoundtrip() {
    let account = "vault.macos.tenant.key"
    let initialSecret = "  macos-alpha-🔒-\t\n  "
    let updatedSecret = "  macos-beta-updated  "

    let missingReadExp = expectation(description: "missing read")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertNil(result as? FlutterError)
      XCTAssertNil(result)
      missingReadExp.fulfill()
    }
    wait(for: [missingReadExp], timeout: 5.0)

    let missingDeleteExp = expectation(description: "missing delete")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, false)
      missingDeleteExp.fulfill()
    }
    wait(for: [missingDeleteExp], timeout: 5.0)

    let writeExp = expectation(description: "initial write")
    handler.write(args: ["account": account, "value": initialSecret]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertNil(result as? FlutterError)
      XCTAssertEqual(result as? Bool, true)
      writeExp.fulfill()
    }
    wait(for: [writeExp], timeout: 5.0)
    XCTAssertEqual(fakeStore.updateCalls, 1)
    XCTAssertEqual(fakeStore.addCalls, 1)
    // macOS builds omit kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly to avoid -34018 without paid provisioning.
    XCTAssertNil(fakeStore.lastAddAttributes?[kSecAttrAccessible as String])

    let readExp = expectation(description: "initial read")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? String, initialSecret)
      readExp.fulfill()
    }
    wait(for: [readExp], timeout: 5.0)

    let overwriteExp = expectation(description: "overwrite write")
    handler.write(args: ["account": account, "value": updatedSecret]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertNil(result as? FlutterError)
      XCTAssertEqual(result as? Bool, true)
      overwriteExp.fulfill()
    }
    wait(for: [overwriteExp], timeout: 5.0)
    XCTAssertEqual(fakeStore.updateCalls, 2)
    XCTAssertEqual(fakeStore.addCalls, 1)
    XCTAssertNil(fakeStore.lastUpdateAttributes?[kSecAttrAccessible as String])

    let readUpdatedExp = expectation(description: "read updated")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? String, updatedSecret)
      readUpdatedExp.fulfill()
    }
    wait(for: [readUpdatedExp], timeout: 5.0)

    let deleteExp = expectation(description: "delete existing")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, true)
      deleteExp.fulfill()
    }
    wait(for: [deleteExp], timeout: 5.0)

    let readAfterDeleteExp = expectation(description: "read after delete")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertNil(result)
      readAfterDeleteExp.fulfill()
    }
    wait(for: [readAfterDeleteExp], timeout: 5.0)
  }

  func testKeychainMethodCallRoutingErrorPropagationAndInvalidArgs() {
    let account = "macos-routing-account"
    let writeArgs: [String: Any] = ["account": account, "value": "routed-secret"]

    let writeExp = expectation(description: "handle write")
    let handledWrite = handler.handle(
      FlutterMethodCall(methodName: "keychainWrite", arguments: writeArgs),
      args: writeArgs
    ) { result in
      XCTAssertEqual(result as? Bool, true)
      writeExp.fulfill()
    }
    XCTAssertTrue(handledWrite)
    wait(for: [writeExp], timeout: 5.0)

    let readArgs: [String: Any] = ["account": account]
    let readExp = expectation(description: "handle read")
    let handledRead = handler.handle(
      FlutterMethodCall(methodName: "keychainRead", arguments: readArgs),
      args: readArgs
    ) { result in
      XCTAssertEqual(result as? String, "routed-secret")
      readExp.fulfill()
    }
    XCTAssertTrue(handledRead)
    wait(for: [readExp], timeout: 5.0)

    let deleteExp = expectation(description: "handle delete")
    let handledDelete = handler.handle(
      FlutterMethodCall(methodName: "keychainDelete", arguments: readArgs),
      args: readArgs
    ) { result in
      XCTAssertEqual(result as? Bool, true)
      deleteExp.fulfill()
    }
    XCTAssertTrue(handledDelete)
    wait(for: [deleteExp], timeout: 5.0)

    let handledUnknown = handler.handle(
      FlutterMethodCall(methodName: "unhandledMethod", arguments: nil),
      args: [:]
    ) { _ in
      XCTFail("Unknown method must not invoke result callback")
    }
    XCTAssertFalse(handledUnknown)

    let invalidWriteExp = expectation(description: "invalid write")
    handler.write(args: ["account": "   ", "value": "x"]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "invalid_args")
      invalidWriteExp.fulfill()
    }
    wait(for: [invalidWriteExp], timeout: 5.0)

    fakeStore.forcedUpdateStatus = errSecMissingEntitlement
    let failWriteExp = expectation(description: "failed write status")
    handler.write(args: ["account": "err-acct", "value": "secret"]) { result in
      let err = result as? FlutterError
      XCTAssertEqual(err?.code, "keychain_write_failed")
      XCTAssertTrue(err?.message?.contains("\(errSecMissingEntitlement)") == true)
      failWriteExp.fulfill()
    }
    wait(for: [failWriteExp], timeout: 5.0)
    fakeStore.forcedUpdateStatus = nil
  }

  func testKeychainConcurrentSerialQueueThreadSafety() {
    let iterations = 24
    var expectations: [XCTestExpectation] = []
    for idx in 0..<iterations {
      expectations.append(expectation(description: "concurrent macOS op \(idx)"))
    }

    let targetHandler = self.handler!
    for idx in 0..<iterations {
      let exp = expectations[idx]
      let account = "concurrent-\(idx % 4)"
      let value = "payload-\(idx)"
      DispatchQueue.global(qos: .userInitiated).async {
        targetHandler.write(args: ["account": account, "value": value]) { result in
          XCTAssertTrue(Thread.isMainThread)
          XCTAssertNil(result as? FlutterError)
          XCTAssertEqual(result as? Bool, true)
          exp.fulfill()
        }
      }
    }
    wait(for: expectations, timeout: 10.0)
    XCTAssertFalse(fakeStore.concurrentOverlapDetected)

    for slot in 0..<4 {
      let account = "concurrent-\(slot)"
      let readExp = expectation(description: "verify macOS slot \(slot)")
      targetHandler.read(args: ["account": account]) { result in
        XCTAssertTrue(Thread.isMainThread)
        let str = result as? String
        XCTAssertNotNil(str)
        XCTAssertTrue(str?.hasPrefix("payload-") == true)
        readExp.fulfill()
      }
      wait(for: [readExp], timeout: 5.0)
    }
  }

  func testMacStorageBridgeSymlinkResolutionAndSecurityScopedCleanup() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(
      "s3nomi-macos-bridge-tests-\(UUID().uuidString)",
      isDirectory: true
    )
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }

    let realParent = root.appendingPathComponent("real_parent", isDirectory: true)
    try fm.createDirectory(at: realParent, withIntermediateDirectories: true)
    let symlinkParent = root.appendingPathComponent("downloads_symlink", isDirectory: true)
    try fm.createSymbolicLink(at: symlinkParent, withDestinationURL: realParent)

    let targetViaSymlink = symlinkParent.appendingPathComponent("nested_downloads", isDirectory: true)
    let resolved = MainFlutterWindow.resolveCanonicalDownloadsURL(targetViaSymlink)
    let expectedCanonical = realParent.resolvingSymlinksInPath()
      .appendingPathComponent("nested_downloads", isDirectory: true)
    XCTAssertEqual(resolved.path, expectedCanonical.path)
    var isDir: ObjCBool = false
    XCTAssertTrue(fm.fileExists(atPath: resolved.path, isDirectory: &isDir) && isDir.boolValue)

    // Balanced security-scoped directory cleanup across normal return and throwing errors.
    var startCount = 0
    var stopCount = 0
    let observedPath = MainFlutterWindow.withSecurityScopedDirectory(
      targetViaSymlink,
      startAccess: { url in
        XCTAssertEqual(url.path, expectedCanonical.path)
        startCount += 1
        return true
      },
      stopAccess: { url in
        XCTAssertEqual(url.path, expectedCanonical.path)
        stopCount += 1
      }
    ) { resolvedURL in
      XCTAssertEqual(startCount, 1)
      XCTAssertEqual(stopCount, 0)
      return resolvedURL.path
    }
    XCTAssertEqual(observedPath, expectedCanonical.path)
    XCTAssertEqual(startCount, 1)
    XCTAssertEqual(stopCount, 1)

    struct TestFailure: Error {}
    XCTAssertThrowsError(
      try MainFlutterWindow.withSecurityScopedDirectory(
        targetViaSymlink,
        startAccess: { _ in
          startCount += 1
          return true
        },
        stopAccess: { _ in
          stopCount += 1
        }
      ) { _ in
        throw TestFailure()
      }
    )
    XCTAssertEqual(startCount, 2)
    XCTAssertEqual(stopCount, 2)

    // When startAccess returns false, stopAccess must not be invoked.
    MainFlutterWindow.withSecurityScopedDirectory(
      targetViaSymlink,
      startAccess: { _ in
        startCount += 1
        return false
      },
      stopAccess: { _ in
        stopCount += 1
      }
    ) { _ in }
    XCTAssertEqual(startCount, 3)
    XCTAssertEqual(stopCount, 2)
  }
}

private final class FakeKeychainStore: S3nomiKeychainStore {
  private struct KeychainKey: Hashable {
    let service: String
    let account: String
  }

  private let reentrancyGuard = NSLock()
  private var items: [KeychainKey: Data] = [:]

  var updateCalls = 0
  var addCalls = 0
  var copyMatchingCalls = 0
  var deleteCalls = 0
  var concurrentOverlapDetected = false
  var lastUpdateAttributes: [String: Any]?
  var lastAddAttributes: [String: Any]?
  var forcedUpdateStatus: OSStatus?
  var forcedAddStatus: OSStatus?
  var forcedCopyStatus: OSStatus?
  var forcedDeleteStatus: OSStatus?

  private func withSingleWriterGuard<T>(_ body: () -> T) -> T {
    if !reentrancyGuard.try() {
      concurrentOverlapDetected = true
      reentrancyGuard.lock()
    }
    defer { reentrancyGuard.unlock() }
    return body()
  }

  func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
    withSingleWriterGuard {
      updateCalls += 1
      guard let q = query as? [String: Any],
            let attrs = attributesToUpdate as? [String: Any],
            let service = q[kSecAttrService as String] as? String,
            let account = q[kSecAttrAccount as String] as? String,
            let data = attrs[kSecValueData as String] as? Data
      else {
        return errSecParam
      }
      lastUpdateAttributes = attrs
      if let forced = forcedUpdateStatus {
        return forced
      }
      let key = KeychainKey(service: service, account: account)
      guard items[key] != nil else {
        return errSecItemNotFound
      }
      items[key] = data
      return errSecSuccess
    }
  }

  func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    withSingleWriterGuard {
      addCalls += 1
      guard let attrs = attributes as? [String: Any],
            let service = attrs[kSecAttrService as String] as? String,
            let account = attrs[kSecAttrAccount as String] as? String,
            let data = attrs[kSecValueData as String] as? Data
      else {
        return errSecParam
      }
      lastAddAttributes = attrs
      if let forced = forcedAddStatus {
        return forced
      }
      let key = KeychainKey(service: service, account: account)
      if items[key] != nil {
        return errSecDuplicateItem
      }
      items[key] = data
      return errSecSuccess
    }
  }

  func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    withSingleWriterGuard {
      copyMatchingCalls += 1
      guard let q = query as? [String: Any],
            let service = q[kSecAttrService as String] as? String,
            let account = q[kSecAttrAccount as String] as? String
      else {
        return errSecParam
      }
      if let forced = forcedCopyStatus {
        return forced
      }
      let key = KeychainKey(service: service, account: account)
      guard let data = items[key] else {
        return errSecItemNotFound
      }
      if (q[kSecReturnData as String] as? Bool) == true {
        result?.pointee = data as CFData
      }
      return errSecSuccess
    }
  }

  func delete(_ query: CFDictionary) -> OSStatus {
    withSingleWriterGuard {
      deleteCalls += 1
      guard let q = query as? [String: Any],
            let service = q[kSecAttrService as String] as? String,
            let account = q[kSecAttrAccount as String] as? String
      else {
        return errSecParam
      }
      if let forced = forcedDeleteStatus {
        return forced
      }
      let key = KeychainKey(service: service, account: account)
      return items.removeValue(forKey: key) != nil ? errSecSuccess : errSecItemNotFound
    }
  }
}
