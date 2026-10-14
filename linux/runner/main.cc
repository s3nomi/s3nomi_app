#include "my_application.h"

#include <cstdlib>
#include <gdk/gdk.h>

int main(int argc, char** argv) {
  // On VirtIO GPU in Proxmox / VM environments under COSMIC / Wayland,
  // Mesa's Wayland EGL driver deadlocks or fails with "Erroneous EGL call didn't set EGLError",
  // leaving the compositor holding an unconfigured, frozen, unmovable surface.
  // Unconditionally force X11 (via XWayland) to ensure stable rendering and window movement.
  setenv("GDK_BACKEND", "x11", 1);
  gdk_set_allowed_backends("x11");

  g_autoptr(MyApplication) app = my_application_new();
  return g_application_run(G_APPLICATION(app), argc, argv);
}
