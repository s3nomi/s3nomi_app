import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  override func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    super.scene(scene, willConnectTo: session, options: connectionOptions)
    routeDeepLinkContexts(connectionOptions.urlContexts)
  }

  override func scene(
    _ scene: UIScene,
    openURLContexts URLContexts: Set<UIOpenURLContext>
  ) {
    let s3nomiContexts = URLContexts.filter { $0.url.scheme?.lowercased() == "s3nomi" }
    let otherContexts = URLContexts.subtracting(s3nomiContexts)
    if !s3nomiContexts.isEmpty {
      routeDeepLinkContexts(s3nomiContexts)
    }
    if !otherContexts.isEmpty {
      super.scene(scene, openURLContexts: otherContexts)
    }
  }

  private func routeDeepLinkContexts(_ urlContexts: Set<UIOpenURLContext>) {
    guard let appDelegate = UIApplication.shared.delegate as? AppDelegate else {
      return
    }
    for context in urlContexts {
      if appDelegate.handleIncomingDeepLink(context.url) {
        return
      }
    }
  }
}
