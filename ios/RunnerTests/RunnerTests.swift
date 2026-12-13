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

  func testKeychainWipeOnlyScrubReadRefusalAndDelete() {
    let account = "vault.tenant.key"

    // Missing item delete returns false.
    let missingDeleteExp = expectation(description: "missing delete")
    handler.delete(args: ["account": account]) { result in
      XCTAssertTrue(Thread.isMainThread)
      XCTAssertEqual(result as? Bool, false)
      missingDeleteExp.fulfill()
    }
    wait(for: [missingDeleteExp], timeout: 5.0)

    // Pre-seeded legacy entry is scrubbed on read and returns nil.
    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-secret".utf8))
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
    XCTAssertEqual(fakeStore.deleteCalls, 2)

    // Write rejects with keychain_storage_disabled, writes nothing, and best-effort scrubs legacy entry.
    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-secret-2".utf8))
    let writeExp = expectation(description: "write disabled")
    handler.write(args: ["account": account, "value": "blocked-secret"]) { result in
      XCTAssertTrue(Thread.isMainThread)
      let err = result as? FlutterError
      XCTAssertEqual(err?.code, "keychain_storage_disabled")
      writeExp.fulfill()
    }
    wait(for: [writeExp], timeout: 5.0)
    XCTAssertFalse(fakeStore.itemExists(service: testService, account: account))

    // Explicit delete returns true for pre-seeded legacy item and false afterwards.
    fakeStore.seedRawData(service: testService, account: account, data: Data("legacy-secret-3".utf8))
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
    let account = "routing-account"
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

    // Invalid / whitespace-only account rejects with invalid_args across write/read/delete.
    let invalidWriteExp = expectation(description: "invalid write")
    handler.write(args: ["account": "   ", "value": "x"]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "invalid_args")
      invalidWriteExp.fulfill()
    }
    wait(for: [invalidWriteExp], timeout: 5.0)

    let invalidReadExp = expectation(description: "invalid read")
    handler.read(args: ["account": "   "]) { result in
      XCTAssertEqual((result as? FlutterError)?.code, "invalid_args")
      invalidReadExp.fulfill()
    }
    wait(for: [invalidReadExp], timeout: 5.0)

    // OSStatus failure propagation on delete.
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
      expectations.append(expectation(description: "concurrent delete \(idx)"))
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

  func seedRawData(service: String, account: String, data: Data) {
    withSingleWriterGuard {
      items[KeychainKey(service: service, account: account)] = data
    }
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
