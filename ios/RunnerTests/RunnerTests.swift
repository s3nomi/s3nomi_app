import Flutter
import Foundation
import Security
import UIKit
import XCTest
@testable import Runner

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
    let account = "vault.tenant.key"
    let initialSecret = "  alpha-secret-🔒-\t\n  "
    let updatedSecret = "  beta-updated-secret  "

    // Missing item read returns nil and delete returns false.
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

    // Initial write misses update (errSecItemNotFound) and falls back to add.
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
    XCTAssertEqual(
      fakeStore.lastAddAttributes?[kSecAttrAccessible as String] as? String,
      kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
    )

    let readExp = expectation(description: "initial read")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? String, initialSecret)
      readExp.fulfill()
    }
    wait(for: [readExp], timeout: 5.0)

    // Overwrite succeeds directly via update without calling add.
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
    XCTAssertEqual(
      fakeStore.lastUpdateAttributes?[kSecAttrAccessible as String] as? String,
      kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
    )

    let readUpdatedExp = expectation(description: "read updated")
    handler.read(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? String, updatedSecret)
      readUpdatedExp.fulfill()
    }
    wait(for: [readUpdatedExp], timeout: 5.0)

    // Delete removes item and subsequent reads return nil.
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
    let account = "routing-account"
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

    // Invalid / whitespace-only account or missing value must reject with invalid_args.
    let invalidWriteExp = expectation(description: "invalid write")
    handler.write(args: ["account": "   ", "value": "x"]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "invalid_args")
      invalidWriteExp.fulfill()
    }
    wait(for: [invalidWriteExp], timeout: 5.0)

    let missingValueExp = expectation(description: "missing value write")
    handler.write(args: ["account": "valid"]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "invalid_args")
      missingValueExp.fulfill()
    }
    wait(for: [missingValueExp], timeout: 5.0)

    // OSStatus failure propagation across write, read, and delete.
    fakeStore.forcedUpdateStatus = errSecInteractionNotAllowed
    let failWriteExp = expectation(description: "failed write status")
    handler.write(args: ["account": "err-acct", "value": "secret"]) { result in
      let err = result as? FlutterError
      XCTAssertEqual(err?.code, "keychain_write_failed")
      XCTAssertTrue(err?.message?.contains("\(errSecInteractionNotAllowed)") == true)
      failWriteExp.fulfill()
    }
    wait(for: [failWriteExp], timeout: 5.0)
    fakeStore.forcedUpdateStatus = nil

    fakeStore.forcedCopyStatus = errSecAuthFailed
    let failReadExp = expectation(description: "failed read status")
    handler.read(args: ["account": "err-acct"]) { result in
      let err = result as? FlutterError
      XCTAssertEqual(err?.code, "keychain_read_failed")
      XCTAssertTrue(err?.message?.contains("\(errSecAuthFailed)") == true)
      failReadExp.fulfill()
    }
    wait(for: [failReadExp], timeout: 5.0)
    fakeStore.forcedCopyStatus = nil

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

    // Non-UTF-8 raw data returned from keychain fails closed as keychain_read_failed.
    fakeStore.seedRawData(service: testService, account: "bad-utf8", data: Data([0xFF, 0xFE, 0x80]))
    let invalidUtf8Exp = expectation(description: "invalid utf8 read")
    handler.read(args: ["account": "bad-utf8"]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "keychain_read_failed")
      invalidUtf8Exp.fulfill()
    }
    wait(for: [invalidUtf8Exp], timeout: 5.0)
  }

  func testKeychainConcurrentSerialQueueThreadSafety() {
    let iterations = 24
    var expectations: [XCTestExpectation] = []
    for idx in 0..<iterations {
      expectations.append(expectation(description: "concurrent op \(idx)"))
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
      let readExp = expectation(description: "verify slot \(slot)")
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

  func testStorageBridgeSymlinkResolutionSanitizationAndScrubbing() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(
      "s3nomi-ios-bridge-tests-\(UUID().uuidString)",
      isDirectory: true
    )
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }

    let realDir = root.appendingPathComponent("real_docs", isDirectory: true)
    try fm.createDirectory(at: realDir, withIntermediateDirectories: true)
    let symlinkDir = root.appendingPathComponent("alias_docs", isDirectory: true)
    try fm.createSymbolicLink(at: symlinkDir, withDestinationURL: realDir)

    let resolved = S3nomiIosStorageBridge.resolveCanonicalDirectoryURL(symlinkDir)
    XCTAssertEqual(resolved.path, realDir.resolvingSymlinksInPath().path)

    XCTAssertEqual(S3nomiIosStorageBridge.sanitizeFileName(".."), "download.bin")
    XCTAssertEqual(S3nomiIosStorageBridge.sanitizeFileName("."), "download.bin")
    XCTAssertEqual(S3nomiIosStorageBridge.sanitizeFileName("   "), "download.bin")
    XCTAssertEqual(
      S3nomiIosStorageBridge.sanitizeFileName("a/b\\c\0d.txt"),
      "a_b_c_d.txt"
    )

    // scrubAndDeleteDirectory must remove staging files while never following symlinks outside.
    let outsideSecret = root.appendingPathComponent("outside.txt", isDirectory: false)
    let preservedBytes = Data("must-not-be-scrubbed".utf8)
    try preservedBytes.write(to: outsideSecret)

    let stagingDir = root.appendingPathComponent("staging_dir", isDirectory: true)
    try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
    let stagedFile = stagingDir.appendingPathComponent("staged.bin", isDirectory: false)
    try Data("sensitive-staging-bytes".utf8).write(to: stagedFile)
    let escapeLink = stagingDir.appendingPathComponent("escape_link", isDirectory: false)
    try fm.createSymbolicLink(at: escapeLink, withDestinationURL: outsideSecret)

    S3nomiIosStorageBridge.scrubAndDeleteDirectory(stagingDir)

    XCTAssertFalse(fm.fileExists(atPath: stagingDir.path))
    XCTAssertEqual(try Data(contentsOf: outsideSecret), preservedBytes)
  }

  func testSecurityScopedTrackerBalancedAcquireReleaseAndReleaseAll() {
    let tracker = S3nomiSecurityScopedTracker()
    let url1 = URL(fileURLWithPath: "/tmp/s3nomi-scoped-1", isDirectory: true)
    let url2 = URL(fileURLWithPath: "/tmp/s3nomi-unscoped-2", isDirectory: true)
    let url3 = URL(fileURLWithPath: "/tmp/s3nomi-scoped-3", isDirectory: true)

    var started: [URL] = []
    var stopped: [URL] = []

    let res1 = tracker.acquire(
      url: url1,
      startAccess: { url in
        started.append(url)
        return true
      },
      stopAccess: { url in
        stopped.append(url)
      }
    )
    let res2 = tracker.acquire(
      url: url2,
      startAccess: { url in
        started.append(url)
        return false
      },
      stopAccess: { url in
        stopped.append(url)
      }
    )
    let res3 = tracker.acquire(
      url: url3,
      startAccess: { url in
        started.append(url)
        return true
      },
      stopAccess: { url in
        stopped.append(url)
      }
    )

    XCTAssertEqual(tracker.activeCount, 3)
    XCTAssertEqual(started, [url1, url2, url3])
    XCTAssertEqual(stopped, [])

    // Explicit release stops url1 once and is idempotent on repeat calls.
    XCTAssertTrue(tracker.release(handleId: res1.handleId))
    XCTAssertFalse(tracker.release(handleId: res1.handleId))
    XCTAssertEqual(stopped, [url1])
    XCTAssertEqual(tracker.activeCount, 2)

    // releaseAll stops remaining scoped URLs (url3) without calling stop on unscoped url2.
    tracker.releaseAll()
    XCTAssertEqual(tracker.activeCount, 0)
    XCTAssertEqual(Set(stopped), Set([url1, url3]))
    XCTAssertEqual(stopped.count, 2)
    XCTAssertEqual(res2.displayName, "s3nomi-unscoped-2")
    XCTAssertEqual(res3.displayName, "s3nomi-scoped-3")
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

  func seedRawData(service: String, account: String, data: Data) {
    withSingleWriterGuard {
      items[KeychainKey(service: service, account: account)] = data
    }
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
