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

  private func isInSecureLayer(_ window: UIWindow) -> Bool {
    guard let owner = window.layer.superlayer?.delegate else { return false }
    return String(describing: type(of: owner)).contains("CanvasView")
  }

}
