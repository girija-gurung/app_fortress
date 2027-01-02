import Flutter
import UIKit
import XCTest

@testable import app_fortress

class RunnerTests: XCTestCase {

  func testScreenProtectionFollowsAReplacedWindow() throws {
    let scene = try XCTUnwrap(
      UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
    let oldWindow = try XCTUnwrap(
      scene.windows.first { $0.rootViewController is FlutterViewController })
    let plugin = AppFortressPlugin()
    plugin.handle(FlutterMethodCall(methodName: "enableScreenProtection", arguments: nil)) { _ in }
    XCTAssertTrue(isInSecureLayer(oldWindow))

    let newWindow = UIWindow(windowScene: scene)
    newWindow.rootViewController = FlutterViewController(project: nil, nibName: nil, bundle: nil)
    newWindow.isHidden = false
    oldWindow.windowScene = nil
    defer {
      plugin.handle(FlutterMethodCall(methodName: "disableScreenProtection", arguments: nil)) { _ in }
      oldWindow.windowScene = scene
      newWindow.windowScene = nil
    }
    NotificationCenter.default.post(name: UIApplication.didBecomeActiveNotification, object: nil)

    XCTAssertTrue(isInSecureLayer(newWindow))
  }

  func testBuildFromXcodeIsSideloaded() throws {
    var info: [String: Any]?
    let done = expectation(description: "info")
    AppFortressPlugin().handle(
      FlutterMethodCall(methodName: "getDeviceSecurityInfo", arguments: nil)
    ) { result in
      info = result as? [String: Any]
      done.fulfill()
    }
    wait(for: [done], timeout: 30)
    XCTAssertEqual(try XCTUnwrap(info)["installSource"] as? String, "sideloaded")
  }

  func testInstallSource() throws {
    func profile(certificate: String) throws -> Data {
      // The plist sits inside a signed file, and the name inside a certificate.
      let plist = try PropertyListSerialization.data(
        fromPropertyList: ["DeveloperCertificates": [Data([0x30, 0x0c]) + Data(certificate.utf8)]],
        format: .xml, options: 0)
      return Data([0x30, 0x82, 0xff]) + plist + Data([0x00, 0xff])
    }
    let testFlight = try profile(certificate: "TestFlight Beta Distribution")
    let adHoc = try profile(certificate: "Apple Distribution: Example")

    for (hasProfile, data, receipt, expected) in [
      (true, testFlight, "sandboxReceipt", "testflight"),
      (true, adHoc, "sandboxReceipt", "sideloaded"),
      (true, Data("broken".utf8), "sandboxReceipt", "sideloaded"),
      (true, nil, "receipt", "sideloaded"),
      (false, nil, "sandboxReceipt", "testflight"),
      (false, nil, "receipt", "appstore"),
      (false, nil, nil, "sideloaded"),
    ] as [(Bool, Data?, String?, String)] {
      XCTAssertEqual(
        AppFortressPlugin.installSource(
          hasProfile: hasProfile, profile: data, receiptName: receipt),
        expected)
    }
  }

  private func isInSecureLayer(_ window: UIWindow) -> Bool {
    guard let owner = window.layer.superlayer?.delegate else { return false }
    return String(describing: type(of: owner)).contains("CanvasView")
  }

}
