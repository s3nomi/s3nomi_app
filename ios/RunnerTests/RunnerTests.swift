import Flutter
import Foundation
import UIKit
import XCTest
@testable import Runner

final class RunnerTests: XCTestCase {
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

    let missingNestedViaSymlink = symlinkDir.appendingPathComponent(
      "nested_vault",
      isDirectory: true
    )
    let resolvedNested = S3nomiIosStorageBridge.resolveCanonicalDirectoryURL(
      missingNestedViaSymlink
    )
    let expectedNested = realDir.resolvingSymlinksInPath()
      .appendingPathComponent("nested_vault", isDirectory: true)
    XCTAssertEqual(resolvedNested.path, expectedNested.path)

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
