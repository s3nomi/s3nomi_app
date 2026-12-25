#include "flutter_window.h"

#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>
#include <flutter/method_result_functions.h>
#include <flutter/standard_method_codec.h>

#include <memory>
#include <optional>
#include <string>

#include "flutter/generated_plugin_registrant.h"

extern void S3nomiIpcSetTargetHwnd(HWND hwnd);
extern bool S3nomiIpcPopPendingDeepLink(std::string* out_uri);
extern void S3nomiIpcRebufferDeepLink(const std::string& uri);
extern void S3nomiIpcScrubString(std::string* s);

namespace {

constexpr char kDeepLinkChannelName[] = "com.s3nomi.app/deep_link";
constexpr UINT kDeepLinkWmMessage = WM_APP + 0x41;
constexpr UINT kFocusWmMessage = WM_APP + 0x42;

std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>>
    g_deep_link_channel;
bool g_dart_ready = false;

void BringWindowToForeground(HWND hwnd) {
  if (hwnd == nullptr) {
    return;
  }
  if (::IsIconic(hwnd)) {
    (void)::ShowWindow(hwnd, SW_RESTORE);
  }
  (void)::SetForegroundWindow(hwnd);
}

void DrainPendingDeepLinks() {
  if (!g_dart_ready || !g_deep_link_channel) {
    return;
  }
  std::string uri;
  while (S3nomiIpcPopPendingDeepLink(&uri)) {
    auto saved_uri = std::make_shared<std::string>(uri);
    auto result_handler =
        std::make_unique<flutter::MethodResultFunctions<flutter::EncodableValue>>(
            [saved_uri](const flutter::EncodableValue* /*result*/) {
              S3nomiIpcScrubString(saved_uri.get());
            },
            [saved_uri](const std::string& /*error_code*/,
                        const std::string& /*error_message*/,
                        const flutter::EncodableValue* /*error_details*/) {
              S3nomiIpcRebufferDeepLink(*saved_uri);
              S3nomiIpcScrubString(saved_uri.get());
            },
            [saved_uri]() {
              S3nomiIpcRebufferDeepLink(*saved_uri);
              S3nomiIpcScrubString(saved_uri.get());
            });
    g_deep_link_channel->InvokeMethod(
        "onDeepLink", std::make_unique<flutter::EncodableValue>(uri),
        std::move(result_handler));
    S3nomiIpcScrubString(&uri);
  }
}

void RegisterDeepLinkChannel(flutter::BinaryMessenger* messenger) {
  g_dart_ready = false;
  g_deep_link_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          messenger, kDeepLinkChannelName,
          &flutter::StandardMethodCodec::GetInstance());
  g_deep_link_channel->SetMethodCallHandler(
      [](const flutter::MethodCall<flutter::EncodableValue>& call,
         std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
             result) {
        if (call.method_name() == "consumeInitialDeepLink") {
          g_dart_ready = true;
          std::string initial_uri;
          if (S3nomiIpcPopPendingDeepLink(&initial_uri)) {
            result->Success(flutter::EncodableValue(initial_uri));
            S3nomiIpcScrubString(&initial_uri);
          } else {
            result->Success(flutter::EncodableValue());
          }
          // Flush any additional queued deep links now that Dart is ready.
          DrainPendingDeepLinks();
        } else {
          result->NotImplemented();
        }
      });
}

}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  RegisterDeepLinkChannel(flutter_controller_->engine()->messenger());
  S3nomiIpcSetTargetHwnd(GetHandle());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  S3nomiIpcSetTargetHwnd(nullptr);
  g_dart_ready = false;
  if (g_deep_link_channel) {
    g_deep_link_channel->SetMethodCallHandler(nullptr);
    g_deep_link_channel = nullptr;
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      if (flutter_controller_ && flutter_controller_->engine()) {
        flutter_controller_->engine()->ReloadSystemFonts();
      }
      break;
    case kDeepLinkWmMessage:
      BringWindowToForeground(hwnd);
      DrainPendingDeepLinks();
      return 0;
    case kFocusWmMessage:
      BringWindowToForeground(hwnd);
      return 0;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
