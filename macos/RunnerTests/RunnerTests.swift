import Cocoa
import FlutterMacOS
import Foundation
import XCTest
@testable import s3nomi_app

final class RunnerTests: XCTestCase {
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
