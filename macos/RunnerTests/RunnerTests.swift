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

  func testKeychainWipeOnlyScrubReadRefusalAndDelete() {
    let account = "vault.macos.tenant.key"

    let missingDeleteExp = expectation(description: "missing delete")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, false)
      missingDeleteExp.fulfill()
    }
    wait(for: [missingDeleteExp], timeout: 5.0)

    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-mac-secret".utf8))
    XCTAssertTrue(fakeStore.itemExists(service: testService, account: account))
    let readExp = expectation(description: "wipe-only read scrubs legacy")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertNil(result as? FlutterError)
      XCTAssertNil(result)
      readExp.fulfill()
    }
    wait(for: [readExp], timeout: 5.0)
    XCTAssertFalse(fakeStore.itemExists(service: testService, account: account))

    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-mac-secret-2".utf8))
    let writeExp = expectation(description: "write disabled")
    handler.write(args: ["account": account, "value": "blocked-mac-secret"]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual((result as? FlutterError)?.code, "keychain_storage_disabled")
      writeExp.fulfill()
    }
    wait(for: [writeExp], timeout: 5.0)
    XCTAssertFalse(fakeStore.itemExists(service: testService, account: account))

    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-mac-secret-3".utf8))
    let deleteExp = expectation(description: "delete existing legacy item")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, true)
      deleteExp.fulfill()
    }
    wait(for: [deleteExp], timeout: 5.0)
    XCTAssertFalse(fakeStore.itemExists(service: testService, account: account))

    let repeatDeleteExp = expectation(description: "repeat delete returns false")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, false)
      repeatDeleteExp.fulfill()
    }
    wait(for: [repeatDeleteExp], timeout: 5.0)
  }

  func testKeychainMethodCallRoutingErrorPropagationAndInvalidArgs() {
    let account = "macos-routing-account"
    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-routed".utf8))

    let writeArgs: [String: Any] = ["account": account, "value": "routed-secret"]
    let writeExp = expectation(description: "handle write disabled")
    let handledWrite = handler.handle(
      FlutterMethodCall(methodName: "keychainWrite", arguments: writeArgs),
      args: writeArgs
    ) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "keychain_storage_disabled")
      writeExp.fulfill()
    }
    XCTAssertTrue(handledWrite)
    wait(for: [writeExp], timeout: 5.0)
    XCTAssertFalse(fakeStore.itemExists(service: testService, account: account))

    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-routed-2".utf8))
    let readArgs: [String: Any] = ["account": account]
    let readExp = expectation(description: "handle read scrubs and returns nil")
    let handledRead = handler.handle(
      FlutterMethodCall(methodName: "keychainRead", arguments: readArgs),
      args: readArgs
    ) { result in
      XCTAssertNil(result)
      readExp.fulfill()
    }
    XCTAssertTrue(handledRead)
    wait(for: [readExp], timeout: 5.0)

    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-routed-3".utf8))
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

    fakeStore.forcedDeleteStatus = errSecMissingEntitlement
    let failDeleteExp = expectation(description: "failed delete status")
    handler.delete(args: ["account": "err-acct"]) { result in
      let err = result as? FlutterError
      XCTAssertEqual(err?.code, "keychain_delete_failed")
      XCTAssertTrue(err?.message?.contains("\(errSecMissingEntitlement)") == true)
      failDeleteExp.fulfill()
    }
    wait(for: [failDeleteExp], timeout: 5.0)
    fakeStore.forcedDeleteStatus = nil
  }

  func testKeychainConcurrentSerialQueueThreadSafety() {
    let iterations = 24
    var expectations: [XCTestExpectation] = []
    for idx in 0..<iterations {
      let account = "concurrent-\(idx % 4)"
      fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-\(idx)".utf8))
      expectations.append(expectation(description: "concurrent macOS delete \(idx)"))
    }

    let targetHandler = self.handler!
    for idx in 0..<iterations {
      let exp = expectations[idx]
      let account = "concurrent-\(idx % 4)"
      DispatchQueue.global(qos: .userInitiated).async {
        targetHandler.delete(args: ["account": account]) { result in
          XCTAssertTrue(Thread.isMainThread)
          XCTAssertNil(result as? FlutterError)
          XCTAssertNotNil(result as? Bool)
          exp.fulfill()
        }
      }
    }
    wait(for: expectations, timeout: 10.0)
    XCTAssertFalse(fakeStore.concurrentOverlapDetected)
    for slot in 0..<4 {
      XCTAssertFalse(fakeStore.itemExists(service: testService, account: "concurrent-\(slot)"))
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

  var deleteCalls = 0
  var concurrentOverlapDetected = false
  var forcedDeleteStatus: OSStatus?

  private func withSingleWriterGuard<T>(_ body: () -> T) -> T {
    if !reentrancyGuard.try() {
      concurrentOverlapDetected = true
      reentrancyGuard.lock()
    }
    defer { reentrancyGuard.unlock() }
    return body()
  }

  func itemExists(service: String, account: String) -> Bool {
    withSingleWriterGuard {
      items[KeychainKey(service: service, account: account)] != nil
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
