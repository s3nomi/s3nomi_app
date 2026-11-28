#include "my_application.h"

#include <cstdlib>
#include <gdk/gdk.h>

int main(int argc, char** argv) {
  // Honor any explicit non-empty user GDK_BACKEND override without restricting
  // gdk_set_allowed_backends(). Otherwise, prefer X11 (via XWayland) when DISPLAY
  // is present (avoiding VirtIO/COSMIC Mesa Wayland EGL deadlocks) while allowing
  // fallback to native Wayland when XWayland is absent or DISPLAY is unset.
  const char* user_backend = std::getenv("GDK_BACKEND");
  if (user_backend == nullptr || user_backend[0] == '\0') {
    const char* display = std::getenv("DISPLAY");
    const bool has_display = display != nullptr && display[0] != '\0';
    const char* target_backend = has_display ? "x11,wayland" : "wayland";
    setenv("GDK_BACKEND", target_backend, 0);
    gdk_set_allowed_backends(target_backend);
  }

  g_autoptr(MyApplication) app = my_application_new();
  return g_application_run(G_APPLICATION(app), argc, argv);
}
